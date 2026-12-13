import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { listMembers, type Member } from "../engine/members.js";
import { loadTargetUnits } from "../engine/scan.js";
import { openZip } from "../formats/artifact.js";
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
const MAX_TRACKED = 1_000_000;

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
    const NATIVE_IN_ARCHIVE = /(\.so|\.dll|\.dylib)$|\/Frameworks\/[^/]+\.framework\/[^/.]+$|^Payload\/[^/]+\.app\/[^/.]+$/;
    const natives: Member[] =
      listing.kind === "pe" || listing.kind === "macho" || listing.kind === "elf"
        ? listing.members
        : listing.members.filter((x) => NATIVE_IN_ARCHIVE.test(x.name));
    let total = 0;
    let unstripped = 0;
    let pdbLeaks = 0;
    for (const n of natives.slice(0, 200)) {
      const buf = await n.read();
      const f = buf && binaryFacts(buf);
      if (!f) continue;
      total++;
      if (f.stripped === false) unstripped++;
      if (f.pdbPath) pdbLeaks++;
    }
    if (total) m.binaries = { total, unstripped, pdbLeaks };

    if (listing.kind === "apk") {
      const descriptors = await apkClassDescriptors(await openZip(target.path));
      const cov = measureObfuscation(descriptors);
      if (cov.inScope > 0) m.classes = { inScope: cov.inScope, obfuscatedRatio: Number(cov.coverage.toFixed(4)) };
    }
  }
  return m;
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

// ── optional external adversary: jadx ───────────────────────────────────────

export type Runner = (cmd: string, args: string[], timeoutMs: number) => Promise<{ code: number | null; stdout: string; stderr: string; missing?: boolean }>;

export const defaultRunner: Runner = (cmd, args, timeoutMs) =>
  new Promise((resolve) => {
    const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
    child.stdout.on("data", (d) => (stdout = (stdout + d).slice(-200_000)));
    child.stderr.on("data", (d) => (stderr = (stderr + d).slice(-200_000)));
    child.on("error", (e: NodeJS.ErrnoException) => {
      clearTimeout(timer);
      resolve({ code: null, stdout, stderr, missing: e.code === "ENOENT" });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr });
    });
  });

export interface JadxResult {
  status: "ok" | "skipped" | "failed";
  reason?: string;
  /** Decompiled classes jadx wrote; fewer = harder to read. */
  decompiledClasses?: number;
  /** Methods jadx could not decompile ("Method not decompiled"/errors). */
  decompileErrors?: number;
}

/** Run jadx on an APK as a real decompiler adversary. Skipped (not failed) when jadx isn't installed. */
export async function runJadx(apk: string, runner: Runner = defaultRunner, timeoutMs = 10 * 60_000): Promise<JadxResult> {
  const out = await mkdtemp(path.join(tmpdir(), "are-jadx-"));
  try {
    const r = await runner("jadx", ["--no-res", "--log-level", "WARN", "-d", out, apk], timeoutMs);
    if (r.missing) return { status: "skipped", reason: "jadx is not installed (https://github.com/skylot/jadx)" };
    // jadx exits non-zero when some classes fail to decompile, which is itself a signal, not a crash.
    const text = `${r.stdout}\n${r.stderr}`;
    const classes = Number(/(\d+)\s+classes?\s+(?:decompiled|written)/i.exec(text)?.[1] ?? NaN);
    const errors = (text.match(/\b(?:ERROR|Method not decompiled|Code restructure failed)\b/g) ?? []).length;
    if (r.code === null) return { status: "failed", reason: "jadx did not finish (timeout)" };
    return { status: "ok", decompiledClasses: Number.isNaN(classes) ? undefined : classes, decompileErrors: errors };
  } finally {
    await rm(out, { recursive: true, force: true }).catch(() => {});
  }
}

export interface NmResult {
  status: "ok" | "skipped" | "failed";
  reason?: string;
  /** Defined symbols `nm` can list (what a quick native triage sees). */
  definedSymbols?: number;
}

/** Count defined symbols with the system `nm` — the first thing an analyst runs on a native binary. */
export async function runNm(file: string, runner: Runner = defaultRunner, timeoutMs = 60_000): Promise<NmResult> {
  const r = await runner("nm", [file], timeoutMs);
  if (r.missing) return { status: "skipped", reason: "nm is not installed" };
  if (r.code === null) return { status: "failed", reason: "nm did not finish (timeout)" };
  // Lines look like "<addr> T _name"; undefined imports have type U/u and are not the program's own symbols.
  const defined = r.stdout.split("\n").filter((l) => /^\s*[0-9a-fA-F]+\s+[A-Za-z]\s+\S+/.test(l) && !/^\s*[0-9a-fA-F]+\s+[Uu]\s/.test(l)).length;
  if (r.code !== 0 && defined === 0) return { status: "ok", definedSymbols: 0, reason: "no symbols (stripped) or unsupported format" };
  return { status: "ok", definedSymbols: defined };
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
