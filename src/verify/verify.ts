import { listMembers, type MemberListing } from "../engine/members.js";
import { loadTargetUnits } from "../engine/scan.js";
import { isNativeKind, openZip } from "../formats/artifact.js";
import { apkClassDescriptors, measureObfuscation } from "../formats/apk.js";
import { binaryFacts } from "../formats/binfacts.js";
import { findSecrets } from "../analysis/secrets.js";
import type { Target } from "../core/types.js";

/**
 * Verify — the adversary's view.
 *
 * `diagnose` asks "is a defense present?". `verify` asks the question that
 * matters: "after hardening, how much can a reverse engineer still *recover*?"
 * It measures what falls out of the artifact with no tooling beyond what every
 * analyst has (string extraction, DEX class tables, binary headers), and
 * compares a before/after pair so a protection that doesn't actually reduce
 * recoverability is visible.
 *
 * These are proxies, not proofs: a determined attacker with a decompiler and
 * time recovers more. Treat a clean result as "no cheap wins left".
 */

export interface RecoverabilityMetrics {
  kind: string;
  /** camelCase multi-word identifiers visible in strings (e.g. `validateLicenseKey`). */
  readableIdentifiers: number;
  /** Distinct http(s) URLs/endpoints recoverable from strings. */
  urls: number;
  /** Build-machine / source paths leaked into the artifact. */
  sourcePathLeaks: number;
  /** Distinct secret-shaped values (never stored or printed in full). */
  secrets: number;
  /** Android: in-scope classes and the fraction with obfuscated names (0..1). */
  classes?: { inScope: number; obfuscatedRatio: number };
  /** Native binaries: how many keep a full symbol table / leak a PDB path. */
  binaries?: { total: number; unstripped: number; pdbLeaks: number };
  /** Debug artifacts shipped alongside the code. */
  debugArtifacts: number;
  /** Distinct Objective-C class symbols and Swift mangled symbols recoverable (the class-dump surface). */
  runtimeSymbols: number;
}

const IDENT = /\b[a-z]{2,}(?:[A-Z][a-z0-9]{2,}){1,}\b/g;
const URL_RE = /\bhttps?:\/\/[^\s"'<>\\)]{4,}/g;
const PATH_LEAK = /(?:\/Users\/[\w.-]+\/|\/home\/[\w.-]+\/|[A-Z]:\\Users\\[\w.-]+\\|\/build\/|\/workspace\/)[^\s"']{3,}/g;
const DEBUG_FILE = /(\.map$|\.pdb$|\.dSYM\/|(^|\/)mapping\.txt$|\.debug$|\.dwarf$)/i;
const RUNTIME_SYM = /_?OBJC_CLASS_\$_\w+|_\$s[0-9A-Za-z_]{8,}/g;
const NATIVE_IN_ARCHIVE = /(\.so|\.dll|\.dylib)$|\/Frameworks\/[^/]+\.framework\/[^/.]+$|^Payload\/[^/]+\.app\/[^/.]+$/;
const MAX_TRACKED = 1_000_000;
const MAX_BINARIES = 200;

function collect(re: RegExp, text: string, into: Set<string>): void {
  re.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) && into.size < MAX_TRACKED) into.add(m[0]);
}

export async function measureRecoverability(target: Target): Promise<RecoverabilityMetrics> {
  const loaded = await loadTargetUnits(target, { includeResources: true });
  if (loaded.kind === "missing") throw new Error(`Target not found: ${target.path}`);
  if (!loaded.scannable) throw new Error(loaded.hint ?? `Cannot inspect ${loaded.kind} target`);

  const idents = new Set<string>();
  const urls = new Set<string>();
  const leaks = new Set<string>();
  const secrets = new Set<string>();
  const syms = new Set<string>();
  for (const u of loaded.units) {
    collect(IDENT, u.text, idents);
    collect(URL_RE, u.text, urls);
    collect(PATH_LEAK, u.text, leaks);
    collect(RUNTIME_SYM, u.text, syms);
    for (const s of findSecrets(u.text)) secrets.add(s.key);
  }

  const m: RecoverabilityMetrics = {
    kind: loaded.kind,
    readableIdentifiers: idents.size,
    urls: urls.size,
    sourcePathLeaks: leaks.size,
    secrets: secrets.size,
    debugArtifacts: 0,
    runtimeSymbols: syms.size,
  };

  const listing = await listMembers(target.path);
  if (listing) {
    m.debugArtifacts = listing.members.filter((x) => DEBUG_FILE.test(x.name)).length;
    m.binaries = await measureBinaries(listing);
    if (listing.kind === "apk") m.classes = await measureClasses(target.path);
  }
  return m;
}

/** Symbol tables and PDB paths left in the target's native binaries; undefined when it has none. */
async function measureBinaries(listing: MemberListing): Promise<RecoverabilityMetrics["binaries"]> {
  const natives = isNativeKind(listing.kind) ? listing.members : listing.members.filter((x) => NATIVE_IN_ARCHIVE.test(x.name));
  const out = { total: 0, unstripped: 0, pdbLeaks: 0 };
  for (const n of natives.slice(0, MAX_BINARIES)) {
    const buf = await n.read();
    const facts = buf && binaryFacts(buf);
    if (!facts) continue;
    out.total++;
    if (facts.stripped === false) out.unstripped++;
    if (facts.pdbPath) out.pdbLeaks++;
  }
  return out.total ? out : undefined;
}

/** Share of an APK's own classes with obfuscated names; undefined when none are in scope. */
async function measureClasses(apkPath: string): Promise<RecoverabilityMetrics["classes"]> {
  const cov = measureObfuscation(await apkClassDescriptors(await openZip(apkPath)));
  return cov.inScope > 0 ? { inScope: cov.inScope, obfuscatedRatio: Number(cov.coverage.toFixed(4)) } : undefined;
}

export type Direction = "lower-better" | "higher-better";
export type Verdict = "improved" | "same" | "regressed";

export interface MetricDelta {
  metric: string;
  before: number;
  after: number;
  verdict: Verdict;
}

export interface VerifyComparison {
  deltas: MetricDelta[];
  regressed: boolean;
  improved: number;
}

function judge(before: number, after: number, dir: Direction, tolerance: number): Verdict {
  const d = dir === "lower-better" ? before - after : after - before;
  if (Math.abs(d) <= tolerance) return "same";
  return d > 0 ? "improved" : "regressed";
}

/** Flatten metrics to comparable numbers. Ratios use a 2% tolerance, counts must match exactly. */
function flatten(m: RecoverabilityMetrics): { metric: string; value: number; dir: Direction; tol: number }[] {
  const out: { metric: string; value: number; dir: Direction; tol: number }[] = [
    { metric: "readable identifiers", value: m.readableIdentifiers, dir: "lower-better", tol: 0 },
    { metric: "recoverable URLs", value: m.urls, dir: "lower-better", tol: 0 },
    { metric: "source-path leaks", value: m.sourcePathLeaks, dir: "lower-better", tol: 0 },
    { metric: "secrets", value: m.secrets, dir: "lower-better", tol: 0 },
    { metric: "debug artifacts shipped", value: m.debugArtifacts, dir: "lower-better", tol: 0 },
    { metric: "ObjC/Swift symbols", value: m.runtimeSymbols, dir: "lower-better", tol: 0 },
  ];
  if (m.classes) out.push({ metric: "class-name obfuscation", value: m.classes.obfuscatedRatio, dir: "higher-better", tol: 0.02 });
  if (m.binaries) {
    out.push({ metric: "unstripped native binaries", value: m.binaries.unstripped, dir: "lower-better", tol: 0 });
    out.push({ metric: "PDB path leaks", value: m.binaries.pdbLeaks, dir: "lower-better", tol: 0 });
  }
  return out;
}

/** Compare before/after. Metrics missing on one side (e.g. no classes in a source dir) are skipped. */
export function compareMetrics(before: RecoverabilityMetrics, after: RecoverabilityMetrics): VerifyComparison {
  const b = new Map(flatten(before).map((x) => [x.metric, x]));
  const deltas: MetricDelta[] = [];
  for (const a of flatten(after)) {
    const prev = b.get(a.metric);
    if (!prev) continue;
    deltas.push({ metric: a.metric, before: prev.value, after: a.value, verdict: judge(prev.value, a.value, a.dir, a.tol) });
  }
  return {
    deltas,
    regressed: deltas.some((d) => d.verdict === "regressed"),
    improved: deltas.filter((d) => d.verdict === "improved").length,
  };
}

export function formatMetrics(m: RecoverabilityMetrics): string[] {
  const lines = [
    `readable identifiers : ${m.readableIdentifiers}`,
    `recoverable URLs     : ${m.urls}`,
    `source-path leaks    : ${m.sourcePathLeaks}`,
    `secrets (redacted)   : ${m.secrets}`,
    `debug artifacts      : ${m.debugArtifacts}`,
    `ObjC/Swift symbols   : ${m.runtimeSymbols}`,
  ];
  if (m.classes) lines.push(`class obfuscation    : ${(m.classes.obfuscatedRatio * 100).toFixed(1)}% of ${m.classes.inScope} classes`);
  if (m.binaries) lines.push(`native binaries      : ${m.binaries.total} (${m.binaries.unstripped} unstripped, ${m.binaries.pdbLeaks} PDB leaks)`);
  return lines;
}
