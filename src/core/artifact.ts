import { promises as fs } from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { promisify } from "node:util";
import type { Platform } from "./types.js";

/**
 * Artifact reader — lets ARE inspect *packaged* artifacts (APK/AAB/IPA, PE,
 * Mach-O, ELF) without a source tree, mirroring how REA points its engines at
 * an unknown binary. We deliberately avoid heavy decompilation: for defensive
 * triage, extracting printable strings from the relevant members (DEX, .so,
 * executables, Info.plist, manifests) is enough to tell whether a given class
 * of client-side defense is present. It is dependency-free — a minimal ZIP
 * reader over Node's zlib plus a strings scanner.
 */

const inflateRaw = promisify(zlib.inflateRaw);

export type ArtifactKind =
  | "source-dir"
  | "apk" // also .aab (zip of dex/so)
  | "ipa" // zip of a .app bundle
  | "zip"
  | "pe" // Windows .exe/.dll
  | "macho" // macOS/iOS native binary
  | "elf" // Android/Linux native binary
  | "unknown";

/** A "virtual file": a named unit of text to scan (a source file or an artifact member). */
export interface ScanUnit {
  name: string;
  text: string;
}

// Limits to keep triage bounded on large artifacts.
const MAX_FILE_BYTES = 600 * 1024 * 1024; // refuse absurd inputs
const MAX_ENTRY_BYTES = 64 * 1024 * 1024; // skip giant members
const MAX_STRINGS_PER_UNIT = 2 * 1024 * 1024; // cap extracted corpus per unit
const MIN_STRING_LEN = 4;

/** Members worth extracting strings from, by kind. */
const INTERESTING = {
  apk: (name: string) =>
    /\.(dex)$/i.test(name) ||
    /^lib\/.*\.so$/i.test(name) ||
    name === "AndroidManifest.xml" ||
    name === "resources.arsc" ||
    /^META-INF\/.*\.(RSA|DSA|EC|SF|MF)$/i.test(name),
  ipa: (name: string) =>
    /Payload\/[^/]+\.app\/[^/]+$/i.test(name) || // main binary (no extension)
    /\.(dylib)$/i.test(name) ||
    /Info\.plist$/i.test(name) ||
    /embedded\.mobileprovision$/i.test(name) ||
    /\.entitlements$/i.test(name),
  zip: (_name: string) => true,
} as const;

/** Detect an artifact's kind from its extension and magic bytes. */
export async function detectKind(
  targetPath: string,
  isDirectory: boolean,
): Promise<ArtifactKind> {
  if (isDirectory) return "source-dir";
  const ext = path.extname(targetPath).toLowerCase();
  if (ext === ".apk" || ext === ".aab") return "apk";
  if (ext === ".ipa") return "ipa";
  if (ext === ".zip") return "zip";

  let fh: Awaited<ReturnType<typeof fs.open>> | null = null;
  try {
    fh = await fs.open(targetPath, "r");
    const buf = Buffer.alloc(8);
    const { bytesRead } = await fh.read(buf, 0, 8, 0);
    if (bytesRead < 4) return "unknown";
    // PK.. → zip family (an .apk/.ipa with a non-standard name, or a plain zip)
    if (buf[0] === 0x50 && buf[1] === 0x4b) return "zip";
    // MZ → PE
    if (buf[0] === 0x4d && buf[1] === 0x5a) return "pe";
    // 0x7F 'E' 'L' 'F' → ELF
    if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
      return "elf";
    }
    const magic = buf.readUInt32BE(0);
    // Mach-O (32/64, both endiannesses) and fat binaries.
    if (
      magic === 0xfeedface ||
      magic === 0xcefaedfe ||
      magic === 0xfeedfacf ||
      magic === 0xcffaedfe ||
      magic === 0xcafebabe ||
      magic === 0xbebafeca
    ) {
      return "macho";
    }
    return "unknown";
  } catch {
    return "unknown";
  } finally {
    await fh?.close();
  }
}

/** Extract printable ASCII and UTF-16LE strings from a buffer. */
export function extractStrings(buf: Buffer, min = MIN_STRING_LEN): string {
  const out: string[] = [];
  let budget = MAX_STRINGS_PER_UNIT;

  // ASCII runs.
  let start = -1;
  for (let i = 0; i < buf.length && budget > 0; i++) {
    const c = buf[i];
    const printable = c >= 0x20 && c <= 0x7e;
    if (printable) {
      if (start === -1) start = i;
    } else if (start !== -1) {
      if (i - start >= min) {
        const s = buf.toString("latin1", start, i);
        out.push(s);
        budget -= s.length;
      }
      start = -1;
    }
  }
  if (start !== -1 && buf.length - start >= min) {
    out.push(buf.toString("latin1", start, buf.length));
  }

  // UTF-16LE runs (common in PE/.NET metadata): printable byte followed by 0x00.
  budget = MAX_STRINGS_PER_UNIT;
  start = -1;
  let i = 0;
  for (; i + 1 < buf.length && budget > 0; i += 2) {
    const c = buf[i];
    const hi = buf[i + 1];
    const printable = hi === 0x00 && c >= 0x20 && c <= 0x7e;
    if (printable) {
      if (start === -1) start = i;
    } else if (start !== -1) {
      const len = (i - start) / 2;
      if (len >= min) {
        const s = buf.toString("utf16le", start, i);
        out.push(s);
        budget -= s.length;
      }
      start = -1;
    }
  }
  // Flush a UTF-16 run that reaches the end of the buffer.
  if (start !== -1 && (i - start) / 2 >= min) {
    out.push(buf.toString("utf16le", start, i));
  }

  return out.join("\n");
}

interface ZipEntry {
  name: string;
  method: number;
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
}

/** Parse a ZIP central directory. Handles stored/deflate; skips what it can't read. */
function parseCentralDirectory(buf: Buffer): ZipEntry[] {
  const EOCD_SIG = 0x06054b50;
  // Find EOCD by scanning backwards (comment can be up to 65535 bytes).
  let eocd = -1;
  const minPos = Math.max(0, buf.length - (22 + 0xffff));
  for (let i = buf.length - 22; i >= minPos; i--) {
    if (buf.readUInt32LE(i) === EOCD_SIG) {
      eocd = i;
      break;
    }
  }
  if (eocd === -1) return [];
  let cdOffset = buf.readUInt32LE(eocd + 16);
  const cdCount = buf.readUInt16LE(eocd + 10);
  // ZIP64 (0xffffffff sentinel) is not supported by this minimal reader.
  if (cdOffset === 0xffffffff) return [];

  const entries: ZipEntry[] = [];
  let p = cdOffset;
  for (let n = 0; n < cdCount && p + 46 <= buf.length; n++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) break;
    const method = buf.readUInt16LE(p + 10);
    const compressedSize = buf.readUInt32LE(p + 20);
    const uncompressedSize = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const localHeaderOffset = buf.readUInt32LE(p + 42);
    const name = buf.toString("utf8", p + 46, p + 46 + nameLen);
    entries.push({ name, method, compressedSize, uncompressedSize, localHeaderOffset });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

/** Read and decompress a single ZIP entry's bytes. Returns null if unreadable. */
async function readZipEntry(buf: Buffer, entry: ZipEntry): Promise<Buffer | null> {
  const lh = entry.localHeaderOffset;
  if (lh + 30 > buf.length || buf.readUInt32LE(lh) !== 0x04034b50) return null;
  const nameLen = buf.readUInt16LE(lh + 26);
  const extraLen = buf.readUInt16LE(lh + 28);
  const dataStart = lh + 30 + nameLen + extraLen;
  const dataEnd = dataStart + entry.compressedSize;
  if (dataEnd > buf.length) return null;
  const compressed = buf.subarray(dataStart, dataEnd);
  try {
    if (entry.method === 0) return Buffer.from(compressed); // stored
    if (entry.method === 8) return await inflateRaw(compressed); // deflate
    return null; // unsupported method
  } catch {
    return null;
  }
}

/**
 * Open an artifact and yield scannable {@link ScanUnit}s of extracted strings.
 * For zip-family artifacts, only the members relevant to the kind are read.
 */
export async function readArtifactUnits(
  targetPath: string,
  kind: ArtifactKind,
): Promise<ScanUnit[]> {
  const stat = await fs.stat(targetPath);
  if (stat.size > MAX_FILE_BYTES) {
    throw new Error(`artifact too large to inspect (${stat.size} bytes)`);
  }
  const buf = await fs.readFile(targetPath);

  if (kind === "pe" || kind === "macho" || kind === "elf") {
    return [{ name: path.basename(targetPath), text: extractStrings(buf) }];
  }

  // zip-family: apk / ipa / zip
  const entries = parseCentralDirectory(buf);
  const want =
    kind === "apk" ? INTERESTING.apk : kind === "ipa" ? INTERESTING.ipa : INTERESTING.zip;
  const units: ScanUnit[] = [];
  for (const entry of entries) {
    if (entry.name.endsWith("/")) continue;
    if (!want(entry.name)) continue;
    if (entry.uncompressedSize > MAX_ENTRY_BYTES) continue;
    const bytes = await readZipEntry(buf, entry);
    if (!bytes) continue;
    // Binary XML / arsc / dex / so: extract strings. Text members: keep as-is.
    const isTextual = /\.(xml|plist|sf|mf|entitlements)$/i.test(entry.name);
    const text = isTextual && looksTextual(bytes) ? bytes.toString("utf8") : extractStrings(bytes);
    units.push({ name: entry.name, text });
  }
  return units;
}

function looksTextual(buf: Buffer): boolean {
  const n = Math.min(buf.length, 512);
  let nonPrintable = 0;
  for (let i = 0; i < n; i++) {
    const c = buf[i];
    if (c === 0 || (c < 0x09 && c !== 0x08)) nonPrintable++;
  }
  return nonPrintable / Math.max(1, n) < 0.1;
}

/** Map an artifact kind to the platform it most likely belongs to. */
export function platformForKind(kind: ArtifactKind): Platform | undefined {
  switch (kind) {
    case "apk":
      return "android";
    case "ipa":
      return "ios";
    case "pe":
      return "windows";
    case "macho":
      return "macos";
    default:
      return undefined;
  }
}
