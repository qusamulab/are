/**
 * Core types shared by every ARE defense module.
 *
 * ARE mirrors a reverse-engineering framework (REA) but in reverse: instead of
 * analyzing an unknown binary, each module inspects *your own* artifact, reports
 * how exposed it is to a given class of RE tooling, and can emit hardening for it.
 */

/** Platforms a defense module can target. `common` = runtime defenses that apply everywhere. */
export type Platform =
  | "android"
  | "ios"
  | "windows"
  | "macos"
  | "web"
  | "common";

/** Severity of a diagnosis finding, ordered from least to most urgent. */
export type Severity = "info" | "low" | "medium" | "high" | "critical";

/** Numeric weight used when scoring a report. Higher = worse. */
export const SEVERITY_WEIGHT: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 3,
  high: 7,
  critical: 12,
};

/** A target artifact the user wants to protect (an app bundle, binary, or source dir). */
export interface Target {
  /** Absolute or relative path to the artifact or project. */
  path: string;
  /** Platform the artifact belongs to. */
  platform: Platform;
  /** Coarse kind of the target, e.g. "apk", "ipa", "pe", "macho", "source-dir". */
  kind: string;
}

/** A single weakness (or confirmation of a defense) surfaced by `diagnose`. */
export interface Finding {
  /** Stable id, e.g. "android.frida-detection.missing". */
  id: string;
  /** Short human title. */
  title: string;
  platform: Platform;
  severity: Severity;
  /** What the weakness is and why it matters. */
  description: string;
  /** The RE tool(s) / technique this finding relates to, e.g. ["Frida", "jadx"]. */
  threats: string[];
  /** Concrete evidence gathered from the target (paths, matched strings, etc). */
  evidence?: string[];
  /** How to fix it — often the id of a protect action that resolves it. */
  remediation?: string;
}

/** Result of applying a protection to a target. */
export interface ProtectResult {
  moduleId: string;
  /** Human summary of what was emitted/changed. */
  summary: string;
  /** Files written (generated snippets, patched artifacts, guidance docs). */
  written: string[];
  /** Follow-up steps the user must still do by hand (e.g. wire into build). */
  manualSteps?: string[];
}

/** Options passed to a protect run. */
export interface ProtectOptions {
  /** Directory where generated hardening code / guidance should be written. */
  outDir: string;
  /** If true, describe actions without writing files. */
  dryRun?: boolean;
}

/**
 * A defense module. One module counters one class of RE tooling on one platform.
 * `diagnose` is always available; `protect` is optional (some modules only assess).
 */
export interface DefenseModule {
  /** Stable id, e.g. "android.frida-detection". */
  id: string;
  name: string;
  platform: Platform;
  /** One-line description of what it defends against. */
  description: string;
  /** RE tools / techniques this module is concerned with. */
  threats: string[];
  /** Return true if this module can meaningfully inspect the given target. */
  appliesTo(target: Target): boolean;
  /** Inspect the target and report weaknesses (or confirm a defense is present). */
  diagnose(target: Target): Promise<Finding[]>;
  /** Optionally emit hardening for the target. */
  protect?(target: Target, options: ProtectOptions): Promise<ProtectResult>;
}

/** A scored diagnosis of a target across all applicable modules. */
export interface Report {
  target: Target;
  generatedAt: string;
  findings: Finding[];
  /**
   * Exposure score: sum of severity weights. 0 = no weaknesses detected by the
   * modules that ran. Lower is better. Reported alongside the module count so a
   * low score from few modules isn't mistaken for strong coverage.
   */
  exposureScore: number;
  modulesRun: number;
}
