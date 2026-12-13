import { listMembers, type MemberListing } from "../engine/members.js";
import { emitFiles } from "../engine/scan.js";
import { findingKit, type FindingSpec } from "../core/finding.js";
import type { DefenseModule, Finding, Platform, ProtectOptions, ProtectResult, Target } from "../core/types.js";

export { isNativeBinary } from "../formats/magic.js";

/**
 * Kit for runtime/packaging-specific modules: they all (1) list the target's
 * members, (2) emit findings from what is in them, (3) write one hardening
 * guide on `protect`. This keeps each module to its detection logic.
 */

/** What a runtime module's `detect` returns: a finding minus the bound id/platform/threats. */
export type FindingInput = Omit<FindingSpec, "threats">;

export interface RuntimeModuleConfig {
  id: string;
  name: string;
  description: string;
  threats: string[];
  platforms: Platform[];
  guide: { dir: string[]; file: string; text: string; summary: string };
  detect(listing: MemberListing, target: Target): Promise<FindingInput[]>;
}

export function runtimeModule(c: RuntimeModuleConfig): DefenseModule {
  const platforms = new Set(c.platforms);
  return {
    id: c.id,
    name: c.name,
    platform: "common",
    description: c.description,
    threats: c.threats,
    appliesTo: (t: Target) => platforms.has(t.platform),
    async diagnose(target: Target): Promise<Finding[]> {
      const kit = findingKit(c.id, target.platform, c.threats);
      const listing = await listMembers(target.path);
      if (!listing) return [kit.targetMissing(target.path)];
      const found = await c.detect(listing, target);
      return found.map((f) => kit.make({ ...f, evidence: f.evidence?.slice(0, 8) }));
    },
    async protect(_t: Target, options: ProtectOptions): Promise<ProtectResult> {
      const written = await emitFiles(options, c.guide.dir, { [c.guide.file]: c.guide.text });
      return { moduleId: c.id, summary: c.guide.summary, written, manualSteps: [`Work through ${c.guide.file}; re-run \`are diagnose\` and \`are verify\` afterwards.`] };
    },
  };
}

/** Read a whole member, but only when it is small enough to be worth it. */
export async function readCapped(m: { read(): Promise<Buffer | null> }, maxBytes = 256 * 1024 * 1024): Promise<Buffer | null> {
  const b = await m.read();
  return b && b.length <= maxBytes ? b : null;
}

/** Names worth opening as native binaries: no extension, or an executable/library extension. */
export function isBinaryCandidate(name: string): boolean {
  const base = name.split("/").pop() ?? name;
  return !base.includes(".") || /\.(exe|dll|so|dylib|bin|node|a|out)$/i.test(base);
}
