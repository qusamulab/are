import type { Finding, Platform, Severity } from "./types.js";

/**
 * Finding construction helpers.
 *
 * Every module builds findings whose id starts with the module id and whose
 * platform/threats repeat the module's. A {@link FindingKit} binds those once,
 * so a module states only what is specific to each finding — and the standard
 * "target missing" / "needs source" / "needs artifact" notices read the same
 * everywhere.
 */

export interface FindingSpec {
  /** Appended to the module id: `<moduleId>.<suffix>`. */
  suffix: string;
  title: string;
  severity: Severity;
  description: string;
  evidence?: string[];
  remediation?: string;
  /** Override the module's threats for this finding. */
  threats?: string[];
  /** The check could not judge the target; see {@link Finding.inconclusive}. */
  inconclusive?: boolean;
}

export interface FindingKit {
  readonly moduleId: string;
  /** Build a finding with the bound id prefix, platform and threats. */
  make(spec: FindingSpec): Finding;
  /** Informational finding: a confirmed defense or a plain fact. */
  info(suffix: string, title: string, description: string, evidence?: string[]): Finding;
  /** Informational finding saying the check could not judge the target. */
  notice(suffix: string, title: string, description: string, evidence?: string[]): Finding;
  /** `<id>.target-missing` — the target path does not exist. */
  targetMissing(targetPath: string): Finding;
  /** `<id>.needs-source` — this check reads a source tree, not an artifact. */
  needsSource(hint: string): Finding;
  /** `<id>.needs-artifact` — this check reads a built artifact, not source. */
  needsArtifact(hint: string): Finding;
  /** `<id>.unsupported-target` — the target exists but its contents can't be read. */
  unsupportedTarget(why: string): Finding;
}

/**
 * Bind a module's id, platform and threats.
 *
 * `platform` is the platform findings are reported under; modules that apply
 * to several platforms usually pass the *target's* platform at diagnose time.
 */
export function findingKit(moduleId: string, platform: Platform, threats: string[]): FindingKit {
  const make = (spec: FindingSpec): Finding => {
    const f: Finding = {
      id: `${moduleId}.${spec.suffix}`,
      title: spec.title,
      platform,
      severity: spec.severity,
      description: spec.description,
      threats: spec.threats ?? threats,
    };
    if (spec.evidence !== undefined) f.evidence = spec.evidence;
    if (spec.remediation !== undefined) f.remediation = spec.remediation;
    if (spec.inconclusive) f.inconclusive = true;
    return f;
  };
  const info = (suffix: string, title: string, description: string, evidence?: string[]) =>
    make({ suffix, title, severity: "info", description, evidence });
  const notice = (suffix: string, title: string, description: string, evidence?: string[]) =>
    make({ suffix, title, severity: "info", description, evidence, inconclusive: true });
  return {
    moduleId,
    make,
    info,
    notice,
    targetMissing: (p) => notice("target-missing", "Target path not found", `Could not read target at ${p}.`),
    needsSource: (hint) => notice("needs-source", "Point ARE at the source directory", hint),
    needsArtifact: (hint) => notice("needs-artifact", "Point ARE at a built artifact", hint),
    unsupportedTarget: (why) => notice("unsupported-target", "Target could not be inspected", why),
  };
}

/** `are protect --module <id>` remediation hint. */
export function protectHint(moduleId: string): string {
  return `Run \`are protect --module ${moduleId}\`.`;
}

/** Module id a finding belongs to: the first two dot-segments ("android.frida-detection"). */
export function moduleOfFinding(f: Finding): string {
  return f.id.split(".").slice(0, 2).join(".");
}

/** "N thing(s)" with naive pluralisation. */
export function plural(n: number, word: string, pluralWord = `${word}s`): string {
  return `${n} ${n === 1 ? word : pluralWord}`;
}
