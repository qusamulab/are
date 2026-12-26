import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

/**
 * Optional external adversaries for `are verify --external`: run the tools an
 * analyst would (jadx, nm) and report what they recover. A tool that isn't
 * installed is reported as skipped, never as a pass.
 */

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
