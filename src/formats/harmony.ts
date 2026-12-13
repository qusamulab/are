/**
 * HarmonyOS (stage model) configuration facts.
 *
 * A built `.hap` carries a compiled `module.json` holding both the `app` and
 * `module` sections; a source tree splits them across `AppScope/app.json5` and
 * `<module>/src/main/module.json5`. Both shapes are read here into the facts a
 * reverse engineer looks at first: is it a debug build, which abilities can
 * other apps start, and is cleartext traffic allowed.
 */

export interface HarmonyAbility {
  name: string;
  kind: "ability" | "extension";
  /** Explicit `exported` value; HarmonyOS defaults it to false. */
  exported?: boolean;
  /** Has a launcher skill (home entity/action): must be exported. */
  launcher: boolean;
  /** Permissions a caller must hold. */
  permissions: string[];
  /** Extension type, e.g. "service", "form", "dataShare". */
  type?: string;
}

export interface HarmonyConfigFacts {
  bundleName?: string;
  /** `app.debug` (set to true in debug builds). */
  debug?: boolean;
  abilities: HarmonyAbility[];
  requestPermissions: string[];
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const strs = (v: unknown): string[] => arr(v).filter((x): x is string => typeof x === "string");

function isLauncher(ability: Obj): boolean {
  return arr(ability.skills).some((s) => {
    if (!isObj(s)) return false;
    return strs(s.entities).includes("entity.system.home") || strs(s.actions).some((a) => a === "action.system.home" || a === "ohos.want.action.home");
  });
}

function permissionsOf(a: Obj): string[] {
  const p = a.permissions;
  return typeof p === "string" ? [p] : strs(p);
}

/** Read facts from a parsed module.json / module.json5 / app.json5 (any of them, or the merged compiled form). */
export function analyzeHarmonyConfig(doc: unknown): HarmonyConfigFacts {
  const facts: HarmonyConfigFacts = { abilities: [], requestPermissions: [] };
  if (!isObj(doc)) return facts;
  if (isObj(doc.app)) {
    if (typeof doc.app.bundleName === "string") facts.bundleName = doc.app.bundleName;
    if (typeof doc.app.debug === "boolean") facts.debug = doc.app.debug;
  }
  const mod = isObj(doc.module) ? doc.module : undefined;
  if (!mod) return facts;
  for (const [key, kind] of [["abilities", "ability"], ["extensionAbilities", "extension"]] as const) {
    for (const a of arr(mod[key])) {
      if (!isObj(a) || typeof a.name !== "string") continue;
      facts.abilities.push({
        name: a.name,
        kind,
        exported: typeof a.exported === "boolean" ? a.exported : undefined,
        launcher: isLauncher(a),
        permissions: permissionsOf(a),
        type: typeof a.type === "string" ? a.type : undefined,
      });
    }
  }
  for (const p of arr(mod.requestPermissions)) {
    if (isObj(p) && typeof p.name === "string") facts.requestPermissions.push(p.name);
  }
  return facts;
}

/** Abilities other apps can start without holding a permission (launcher entry excluded). */
export function exposedAbilities(f: HarmonyConfigFacts): HarmonyAbility[] {
  return f.abilities.filter((a) => a.exported === true && !a.launcher && a.permissions.length === 0);
}

/** `network_config.json`: does any base/domain config permit cleartext? Does any pin a key? */
export function analyzeNetworkConfig(doc: unknown): { cleartext: boolean; pinnedDomains: string[] } {
  const out = { cleartext: false, pinnedDomains: [] as string[] };
  if (!isObj(doc)) return out;
  const nsc = isObj(doc["network-security-config"]) ? (doc["network-security-config"] as Obj) : doc;
  const base = nsc["base-config"];
  if (isObj(base) && base.cleartextTrafficPermitted === true) out.cleartext = true;
  for (const d of arr(nsc["domain-config"])) {
    if (!isObj(d)) continue;
    if (d.cleartextTrafficPermitted === true) out.cleartext = true;
    if (isObj(d["pin-set"])) {
      for (const dom of arr(d.domains)) if (isObj(dom) && typeof dom.name === "string") out.pinnedDomains.push(dom.name);
    }
  }
  return out;
}

/** ArkGuard switches that widen obfuscation beyond local names. */
export const ARKGUARD_SWITCHES = [
  "-enable-property-obfuscation",
  "-enable-toplevel-obfuscation",
  "-enable-filename-obfuscation",
  "-enable-export-obfuscation",
] as const;

export interface ObfuscationSetting {
  /** Build option name ("release", "debug", …) or "default". */
  option: string;
  enabled: boolean;
  /** Rule files referenced by ruleOptions.files. */
  files: string[];
}

/** Read `arkOptions.obfuscation.ruleOptions` from a module-level build-profile.json5. */
export function obfuscationSettings(doc: unknown): ObfuscationSetting[] {
  if (!isObj(doc)) return [];
  const out: ObfuscationSetting[] = [];
  const read = (name: string, opt: unknown) => {
    if (!isObj(opt)) return;
    const ark = isObj(opt.arkOptions) ? opt.arkOptions : undefined;
    const obf = ark && isObj(ark.obfuscation) ? ark.obfuscation : undefined;
    const rules = obf && isObj(obf.ruleOptions) ? obf.ruleOptions : undefined;
    if (!rules) return;
    out.push({ option: name, enabled: rules.enable === true, files: strs(rules.files) });
  };
  read("default", doc.buildOption);
  for (const o of arr(doc.buildOptionSet)) if (isObj(o)) read(typeof o.name === "string" ? o.name : "unnamed", o);
  return out;
}
