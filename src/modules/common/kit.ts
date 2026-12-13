import { listMembers, type MemberListing } from "../../core/members.js";
import { emitFiles } from "../../core/scan.js";
import type { DefenseModule, Finding, Platform, ProtectOptions, ProtectResult, Target } from "../../core/types.js";

/**
 * Kit for runtime/packaging-specific modules: they all (1) list the target's
 * members, (2) emit findings from what is in them, (3) write one hardening
 * guide on `protect`. This keeps each module to its detection logic.
 */

export interface FindingInput {
  suffix: string;
  title: string;
  severity: Finding["severity"];
  description: string;
  evidence?: string[];
  remediation?: string;
}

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
      const listing = await listMembers(target.path);
      const base = { platform: target.platform, threats: c.threats };
      if (!listing) {
        return [{ ...base, id: `${c.id}.target-missing`, title: "Target path not found", severity: "info", description: `Could not read target at ${target.path}.` }];
      }
      const found = await c.detect(listing, target);
      return found.map((f) => ({
        ...base,
        id: `${c.id}.${f.suffix}`,
        title: f.title,
        severity: f.severity,
        description: f.description,
        evidence: f.evidence?.slice(0, 8),
        remediation: f.remediation,
      }));
    },
    async protect(_t: Target, options: ProtectOptions): Promise<ProtectResult> {
      const written = await emitFiles(options, c.guide.dir, { [c.guide.file]: c.guide.text });
      return { moduleId: c.id, summary: c.guide.summary, written, manualSteps: [`Work through ${c.guide.file}; re-run \`are diagnose\` and \`are verify\` afterwards.`] };
    },
  };
}

/** Read up to `limit` bytes... whole member, but only when small enough to be worth it. */
export async function readCapped(m: { read(): Promise<Buffer | null> }, maxBytes = 256 * 1024 * 1024): Promise<Buffer | null> {
  const b = await m.read();
  return b && b.length <= maxBytes ? b : null;
}

/** True for ELF / Mach-O / PE magic. */
export function isNativeBinary(b: Buffer): boolean {
  if (b.length < 4) return false;
  const m = b.readUInt32BE(0);
  return b[0] === 0x4d && b[1] === 0x5a ? true : m === 0x7f454c46 || m === 0xfeedface || m === 0xfeedfacf || m === 0xcefaedfe || m === 0xcffaedfe || m === 0xcafebabe;
}

/** Names worth opening as native binaries: no extension, or an executable/library extension. */
export function isBinaryCandidate(name: string): boolean {
  const base = name.split("/").pop() ?? name;
  return !base.includes(".") || /\.(exe|dll|so|dylib|bin|node|a|out)$/i.test(base);
}
