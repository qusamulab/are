import { findingKit, protectHint, type FindingKit } from "../core/finding.js";
import type { DefenseModule, Finding, Platform, Severity, Target } from "../core/types.js";
import { emitProtect, type EmitSpec } from "./emit.js";
import { inspectTarget } from "./target.js";
import { scanTarget, scannedLabel } from "./units.js";

/**
 * The most common ARE module shape — "does this target already contain a given
 * class of client-side defense, and if not, emit it?" — as a declaration.
 */

/** For checks that read a source tree: the notice to return when the target isn't a directory, else null. */
export async function requireSourceDir(target: Target, kit: FindingKit, nonDirHint: string): Promise<Finding | null> {
  const info = await inspectTarget(target.path);
  if (!info.exists) return kit.targetMissing(target.path);
  if (!info.isDirectory) return kit.needsSource(nonDirHint);
  return null;
}

/** {@link requireSourceDir} without a kit. Kept for plugins written against it; new code should bind a `findingKit`. */
export function guardTarget(
  target: Target,
  moduleId: string,
  platform: Platform,
  threats: string[],
  nonDirHint: string,
): Promise<Finding | null> {
  return requireSourceDir(target, findingKit(moduleId, platform, threats), nonDirHint);
}

export interface PresenceModuleConfig {
  id: string;
  name: string;
  platform: Platform;
  description: string;
  threats: string[];
  /** Substrings whose presence means the defense already exists. */
  indicators: string[];
  /** Severity reported when NO indicator is found. */
  missingSeverity: Severity;
  missingTitle: string;
  missingDescription: string;
  presentTitle: string;
  presentDescription: string;
  /** Hint shown when the target can't be inspected. */
  nonDirHint?: string;
  /** Platforms this module should NOT apply to (only meaningful for `common`). */
  excludePlatforms?: Platform[];
  extensions?: Set<string>;
  /** Also scan files whose bare name matches (extension-less configs like `sdkconfig`). */
  includeName?: (name: string) => boolean;
  /** When provided, the module gains a `protect` that writes these files. */
  emit?: EmitSpec;
}

/** Build a {@link DefenseModule} for the "is this defense present?" pattern. */
export function presenceModule(config: PresenceModuleConfig): DefenseModule {
  const nonDirHint =
    config.nonDirHint ?? "Point ARE at the app's source directory. Inspecting a packaged artifact directly is planned.";
  const kit = findingKit(config.id, config.platform, config.threats);

  const module: DefenseModule = {
    id: config.id,
    name: config.name,
    platform: config.platform,
    description: config.description,
    threats: config.threats,

    appliesTo(target: Target): boolean {
      if (config.excludePlatforms?.includes(target.platform)) return false;
      return target.platform === config.platform || config.platform === "common";
    },

    async diagnose(target: Target): Promise<Finding[]> {
      const scan = await scanTarget(target, config.indicators, { extensions: config.extensions, includeName: config.includeName });
      if (scan.kind === "missing") return [kit.targetMissing(target.path)];
      if (!scan.scannable) {
        const description = scan.hint ? `Could not inspect ${scan.kind} artifact: ${scan.hint}. ${nonDirHint}` : nonDirHint;
        return [kit.unsupportedTarget(description)];
      }
      if (scan.result.matched.length === 0) {
        return [
          kit.make({
            suffix: "missing",
            title: config.missingTitle,
            severity: config.missingSeverity,
            description: config.missingDescription,
            evidence: [`${scannedLabel(scan)}, 0 matched`],
            remediation: config.emit ? protectHint(config.id) : undefined,
          }),
        ];
      }
      return [kit.info("present", config.presentTitle, config.presentDescription, scan.result.matched.slice(0, 20))];
    },
  };

  if (config.emit) module.protect = emitProtect(config.id, config.emit);
  return module;
}
