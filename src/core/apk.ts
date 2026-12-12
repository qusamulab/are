import type { ZipArchive } from "./artifact.js";

/**
 * APK structure helpers: which signature schemes an APK uses, and how much of
 * its DEX code R8/ProGuard actually renamed. Both are facts an attacker learns
 * in seconds with apksigner / jadx, so ARE reads them directly from the bytes.
 */

// ── signing schemes ────────────────────────────────────────────────────────

const APK_SIG_BLOCK_MAGIC = "APK Sig Block 42";
const V2_ID = 0x7109871a;
const V3_ID = 0xf05368c0;
const V31_ID = 0x1b93ad61;

export interface SigningSchemes {
  /** JAR signing (META-INF/*.RSA|DSA|EC + .SF). */
  v1: boolean;
  v2: boolean;
  v3: boolean;
  v31: boolean;
}

/** Detect APK signature schemes from the archive's bytes. */
export function signingSchemes(zip: ZipArchive): SigningSchemes {
  const v1 =
    zip.entries.some((e) => /^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(e.name)) &&
    zip.entries.some((e) => /^META-INF\/[^/]+\.SF$/i.test(e.name));
  const out: SigningSchemes = { v1, v2: false, v3: false, v31: false };

  // The APK Signing Block sits immediately before the central directory:
  //   uint64 size | pairs… | uint64 size | 16-byte magic
  const { buf, cdOffset } = zip;
  if (cdOffset < 32) return out;
  if (buf.toString("latin1", cdOffset - 16, cdOffset) !== APK_SIG_BLOCK_MAGIC) return out;
  const blockSize = Number(buf.readBigUInt64LE(cdOffset - 24));
  const blockStart = cdOffset - blockSize - 8;
  if (blockStart < 0) return out;
  let p = blockStart + 8;
  const end = cdOffset - 24;
  while (p + 12 <= end) {
    const len = Number(buf.readBigUInt64LE(p));
    if (len < 4 || p + 8 + len > end) break;
    const id = buf.readUInt32LE(p + 8);
    if (id === V2_ID) out.v2 = true;
    else if (id === V3_ID) out.v3 = true;
    else if (id === V31_ID) out.v31 = true;
    p += 8 + len;
  }
  return out;
}

// ── DEX ────────────────────────────────────────────────────────────────────

function readUleb128(buf: Buffer, off: number): [number, number] {
  let result = 0;
  let shift = 0;
  let p = off;
  for (let i = 0; i < 5; i++) {
    const b = buf[p++];
    result |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) break;
    shift += 7;
  }
  return [result >>> 0, p];
}

/** True if the buffer starts with a DEX header ("dex\n0NN\0"). */
export function isDex(buf: Buffer): boolean {
  return buf.length >= 0x70 && buf.toString("latin1", 0, 4) === "dex\n";
}

/** Class descriptors defined in a DEX file, e.g. "Lcom/example/a/b;". */
export function dexClassDescriptors(buf: Buffer): string[] {
  if (!isDex(buf)) return [];
  const stringIdsSize = buf.readUInt32LE(56);
  const stringIdsOff = buf.readUInt32LE(60);
  const typeIdsSize = buf.readUInt32LE(64);
  const typeIdsOff = buf.readUInt32LE(68);
  const classDefsSize = buf.readUInt32LE(96);
  const classDefsOff = buf.readUInt32LE(100);

  const stringAt = (idx: number): string => {
    if (idx >= stringIdsSize) return "";
    const dataOff = buf.readUInt32LE(stringIdsOff + idx * 4);
    const [, start] = readUleb128(buf, dataOff);
    const end = buf.indexOf(0, start);
    return buf.toString("latin1", start, end === -1 ? start : end);
  };

  const out: string[] = [];
  for (let i = 0; i < classDefsSize; i++) {
    const off = classDefsOff + i * 32;
    if (off + 4 > buf.length) break;
    const classIdx = buf.readUInt32LE(off);
    if (classIdx >= typeIdsSize) continue;
    const descriptorIdx = buf.readUInt32LE(typeIdsOff + classIdx * 4);
    out.push(stringAt(descriptorIdx));
  }
  return out;
}

/**
 * Packages that are framework / platform code. They're excluded from coverage
 * the same way android-obfuscheck scopes its measurement: they're either not
 * yours or not renamed by design.
 */
const OUT_OF_SCOPE = [
  "android/",
  "androidx/",
  "java/",
  "javax/",
  "kotlin/",
  "kotlinx/",
  "dalvik/",
  "com/google/android/",
  "org/intellij/",
  "org/jetbrains/",
];

/** Heuristic: does this class look renamed by R8/ProGuard? */
export function looksObfuscated(descriptor: string): boolean {
  const body = descriptor.replace(/^L/, "").replace(/;$/, "");
  const segments = body.split("/");
  const simple = segments[segments.length - 1].split("$")[0];
  // R8 emits 1–2 char names (a, b, …, aa, Ab) — class names and/or packages.
  if (simple.length > 0 && simple.length <= 2) return true;
  const pkg = segments.slice(0, -1);
  return pkg.length > 0 && pkg.every((s) => s.length <= 2) && simple.length <= 3;
}

export interface ObfuscationCoverage {
  total: number;
  inScope: number;
  obfuscated: number;
  /** 0..1, or NaN when nothing is in scope. */
  coverage: number;
  /** Least-obfuscated packages first (by top two segments). */
  byPackage: { pkg: string; classes: number; obfuscated: number }[];
}

export function measureObfuscation(descriptors: string[]): ObfuscationCoverage {
  const inScope = descriptors.filter((d) => {
    const body = d.replace(/^L/, "");
    return !OUT_OF_SCOPE.some((p) => body.startsWith(p));
  });
  const pkgs = new Map<string, { classes: number; obfuscated: number }>();
  let obfuscated = 0;
  for (const d of inScope) {
    const obf = looksObfuscated(d);
    if (obf) obfuscated++;
    const segs = d.replace(/^L/, "").replace(/;$/, "").split("/");
    const pkg = segs.length > 1 ? segs.slice(0, Math.min(2, segs.length - 1)).join(".") : "(default)";
    const entry = pkgs.get(pkg) ?? { classes: 0, obfuscated: 0 };
    entry.classes++;
    if (obf) entry.obfuscated++;
    pkgs.set(pkg, entry);
  }
  const byPackage = [...pkgs.entries()]
    .map(([pkg, v]) => ({ pkg, ...v }))
    .sort((a, b) => a.obfuscated / a.classes - b.obfuscated / b.classes || b.classes - a.classes);
  return {
    total: descriptors.length,
    inScope: inScope.length,
    obfuscated,
    coverage: inScope.length ? obfuscated / inScope.length : NaN,
    byPackage,
  };
}

/** Collect class descriptors from every classesN.dex in an APK/AAB. */
export async function apkClassDescriptors(zip: ZipArchive): Promise<string[]> {
  const out: string[] = [];
  for (const e of zip.entries) {
    if (!/(^|\/)classes\d*\.dex$/.test(e.name)) continue;
    const buf = await zip.readEntry(e);
    if (buf) out.push(...dexClassDescriptors(buf));
  }
  return out;
}
