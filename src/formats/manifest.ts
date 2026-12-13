import type { XmlElementEvent, XmlValue } from "./axml.js";

/**
 * Facts extracted from an AndroidManifest — the parts that matter to an
 * attacker: debug flags, backup, cleartext traffic, and which components any
 * other app (or `adb shell am`) can invoke directly.
 */

export type ComponentKind = "activity" | "activity-alias" | "service" | "receiver" | "provider";

const COMPONENT_TAGS = new Set<ComponentKind>([
  "activity",
  "activity-alias",
  "service",
  "receiver",
  "provider",
]);

export interface ManifestComponent {
  kind: ComponentKind;
  name: string;
  exported?: boolean;
  permission?: string;
  hasIntentFilter: boolean;
  isLauncher: boolean;
}

export interface ManifestFacts {
  packageName?: string;
  minSdk?: number;
  targetSdk?: number;
  debuggable?: boolean;
  allowBackup?: boolean;
  usesCleartextTraffic?: boolean;
  networkSecurityConfig?: string;
  components: ManifestComponent[];
}

function asBool(v: XmlValue | undefined): boolean | undefined {
  if (typeof v === "boolean") return v;
  if (v === "true") return true;
  if (v === "false") return false;
  return undefined;
}

function asNum(v: XmlValue | undefined): number | undefined {
  if (typeof v === "number") return v;
  if (typeof v === "string" && /^\d+$/.test(v)) return Number(v);
  return undefined;
}

function asStr(v: XmlValue | undefined): string | undefined {
  return typeof v === "string" && v.length > 0 ? v : undefined;
}

/** Walk element events and collect manifest facts. */
export function analyzeManifest(events: XmlElementEvent[]): ManifestFacts {
  const facts: ManifestFacts = { components: [] };
  let current: ManifestComponent | null = null;
  let depthInComponent = 0;
  let inFilter = false;
  let filterHasMain = false;
  let filterHasLauncher = false;

  for (const ev of events) {
    if (ev.type === "start") {
      if (current) depthInComponent++;
      switch (ev.tag) {
        case "manifest":
          facts.packageName = asStr(ev.attrs.package);
          break;
        case "uses-sdk":
          facts.minSdk = asNum(ev.attrs.minSdkVersion);
          facts.targetSdk = asNum(ev.attrs.targetSdkVersion);
          break;
        case "application":
          facts.debuggable = asBool(ev.attrs.debuggable);
          facts.allowBackup = asBool(ev.attrs.allowBackup);
          facts.usesCleartextTraffic = asBool(ev.attrs.usesCleartextTraffic);
          facts.networkSecurityConfig = asStr(ev.attrs.networkSecurityConfig);
          break;
        case "intent-filter":
          if (current) {
            current.hasIntentFilter = true;
            inFilter = true;
            filterHasMain = false;
            filterHasLauncher = false;
          }
          break;
        case "action":
          if (inFilter && ev.attrs.name === "android.intent.action.MAIN") filterHasMain = true;
          break;
        case "category":
          if (inFilter && ev.attrs.name === "android.intent.category.LAUNCHER") {
            filterHasLauncher = true;
          }
          break;
        default:
          if (!current && COMPONENT_TAGS.has(ev.tag as ComponentKind)) {
            current = {
              kind: ev.tag as ComponentKind,
              name: asStr(ev.attrs.name) ?? asStr(ev.attrs.targetActivity) ?? "(unnamed)",
              exported: asBool(ev.attrs.exported),
              permission: asStr(ev.attrs.permission),
              hasIntentFilter: false,
              isLauncher: false,
            };
            depthInComponent = 0;
          }
      }
    } else {
      if (ev.tag === "intent-filter" && inFilter) {
        if (current && filterHasMain && filterHasLauncher) current.isLauncher = true;
        inFilter = false;
      }
      if (current) {
        if (depthInComponent === 0 && ev.tag === current.kind) {
          facts.components.push(current);
          current = null;
        } else {
          depthInComponent--;
        }
      }
    }
  }
  if (current) facts.components.push(current);
  return facts;
}

/**
 * Components another app can start directly: explicitly exported, or (on apps
 * targeting < 31) implicitly exported by having an intent filter. The launcher
 * activity has to be exported, so it is excluded; permission-guarded ones too.
 */
export function exposedComponents(facts: ManifestFacts): ManifestComponent[] {
  return facts.components.filter((c) => {
    if (c.isLauncher || c.permission) return false;
    if (c.exported === true) return true;
    if (c.exported === undefined && c.hasIntentFilter) return true;
    return false;
  });
}
