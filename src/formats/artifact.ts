import { promises as fs } from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { promisify } from "node:util";
import type { Platform } from "../core/types.js";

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
/** Total decompressed bytes one archive may yield, and max central-directory entries (zip-bomb guards). */
export const MAX_ARCHIVE_INFLATED_BYTES = 1024 * 1024 * 1024;
export const MAX_ARCHIVE_ENTRIES = 200_000;
/** Bundled app resources where configs, JS bundles and embedded secrets live. */
const RESOURCE_MEMBER = /^(assets|res\/raw|www|Payload\/[^/]+\.app)\/.+\.(json|js|mjs|txt|xml|plist|properties|ya?ml|env|cfg|conf|ini|html)$|(^|\/)\.env(\.|$)/i;
const MAX_RESOURCE_BYTES = 8 * 1024 * 1024;
const MAX_STRINGS_PER_UNIT = 2 * 1024 * 1024; // cap extracted corpus per unit
const MIN_STRING_LEN = 4;

/** Members worth extracting strings from, by kind. */
const INTERESTING = {
  apk: (name: string) =>
    /\.(dex)$/i.test(name) ||
    /(^|\/)lib\/.*\.so$/i.test(name) ||
    name === "AndroidManifest.xml" ||
    /^res\/xml\/.+\.xml$/i.test(name) || // network_security_config etc.
    name === "resources.arsc" ||
    /^META-INF\/.*\.(RSA|DSA|EC|SF|MF)$/i.test(name),
  ipa: (name: string) =>
    /Payload\/[^/]+\.app\/[^/]+$/i.test(name) || // main binary (no extension)
    /\.(dylib)$/i.test(name) ||
    /\.framework\/[^/.]+$/i.test(name) || // framework binaries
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

export interface ZipEntry {
  name: string;
  method: number;
  compressedSize: number;
  uncompressedSize: number;
  localHeaderOffset: number;
}

/** A parsed ZIP archive held in memory (APK/AAB/IPA are all ZIPs). */
export interface ZipArchive {
  buf: Buffer;
  entries: ZipEntry[];
  /** Offset of the central directory (the APK Signing Block sits right before it). */
  cdOffset: number;
  /** Read and decompress an entry by exact name; null if absent/unreadable. */
  read(name: string): Promise<Buffer | null>;
  /** Read and decompress an entry object. */
  readEntry(entry: ZipEntry): Promise<Buffer | null>;
}

const U32 = 0xffffffff;

function readU64(buf: Buffer, off: number): number {
  // Safe for sizes < 2^53, which covers any artifact we'd load into memory.
  return Number(buf.readBigUInt64LE(off));
}

/** Locate the End Of Central Directory record (and ZIP64 values when present). */
function locateCentralDirectory(buf: Buffer): { cdOffset: number; cdCount: number } | null {
  const EOCD_SIG = 0x06054b50;
  let eocd = -1;
  const minPos = Math.max(0, buf.length - (22 + 0xffff));
  for (let i = buf.length - 22; i >= minPos; i--) {
    if (buf.readUInt32LE(i) === EOCD_SIG) {
      eocd = i;
      break;
    }
  }
  if (eocd === -1) return null;
  let cdOffset = buf.readUInt32LE(eocd + 16);
  let cdCount = buf.readUInt16LE(eocd + 10);

  // ZIP64: the locator sits 20 bytes before the classic EOCD.
  if ((cdOffset === U32 || cdCount === 0xffff) && eocd >= 20) {
    const loc = eocd - 20;
    if (buf.readUInt32LE(loc) === 0x07064b50) {
      const z64 = readU64(buf, loc + 8);
      if (z64 + 56 <= buf.length && buf.readUInt32LE(z64) === 0x06064b50) {
        cdCount = readU64(buf, z64 + 32);
        cdOffset = readU64(buf, z64 + 48);
      }
    }
  }
  if (cdOffset >= buf.length) return null;
  return { cdOffset, cdCount };
}

/** Parse a ZIP central directory, honouring ZIP64 extra fields. */
function parseCentralDirectory(buf: Buffer): { entries: ZipEntry[]; cdOffset: number } {
  const loc = locateCentralDirectory(buf);
  if (!loc) return { entries: [], cdOffset: buf.length };
  const entries: ZipEntry[] = [];
  let p = loc.cdOffset;
  for (let n = 0; n < loc.cdCount && n < MAX_ARCHIVE_ENTRIES && p + 46 <= buf.length; n++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) break;
    const method = buf.readUInt16LE(p + 10);
    let compressedSize = buf.readUInt32LE(p + 20);
    let uncompressedSize = buf.readUInt32LE(p + 24);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    let localHeaderOffset = buf.readUInt32LE(p + 42);
    const name = buf.toString("utf8", p + 46, p + 46 + nameLen);

    // ZIP64 extended information extra field (header id 0x0001).
    if (uncompressedSize === U32 || compressedSize === U32 || localHeaderOffset === U32) {
      let e = p + 46 + nameLen;
      const extraEnd = e + extraLen;
      while (e + 4 <= extraEnd) {
        const id = buf.readUInt16LE(e);
        const size = buf.readUInt16LE(e + 2);
        if (id === 0x0001) {
          let q = e + 4;
          if (uncompressedSize === U32 && q + 8 <= e + 4 + size) {
            uncompressedSize = readU64(buf, q);
            q += 8;
          }
          if (compressedSize === U32 && q + 8 <= e + 4 + size) {
            compressedSize = readU64(buf, q);
            q += 8;
          }
          if (localHeaderOffset === U32 && q + 8 <= e + 4 + size) {
            localHeaderOffset = readU64(buf, q);
          }
          break;
        }
        e += 4 + size;
      }
    }

    entries.push({ name, method, compressedSize, uncompressedSize, localHeaderOffset });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return { entries, cdOffset: loc.cdOffset };
}

/** Read and decompress a single ZIP entry's bytes. Returns null if unreadable. */
async function readZipEntry(buf: Buffer, entry: ZipEntry, maxOut = MAX_ENTRY_BYTES): Promise<Buffer | null> {
  const lh = entry.localHeaderOffset;
  if (lh + 30 > buf.length || buf.readUInt32LE(lh) !== 0x04034b50) return null;
  const nameLen = buf.readUInt16LE(lh + 26);
  const extraLen = buf.readUInt16LE(lh + 28);
  const dataStart = lh + 30 + nameLen + extraLen;
  const dataEnd = dataStart + entry.compressedSize;
  if (dataEnd > buf.length) return null;
  const compressed = buf.subarray(dataStart, dataEnd);
  try {
    if (entry.method === 0) return compressed.length > maxOut ? null : Buffer.from(compressed); // stored
    // Deflate with a hard output cap: the declared size in the header is attacker-controlled.
    if (entry.method === 8) return await inflateRaw(compressed, { maxOutputLength: maxOut });
    return null; // unsupported method
  } catch {
    return null;
  }
}

/** Wrap an in-memory ZIP buffer. */
export function openZipBuffer(buf: Buffer): ZipArchive {
  const { entries, cdOffset } = parseCentralDirectory(buf);
  const byName = new Map(entries.map((e) => [e.name, e]));
  // Cumulative cap so many individually-small entries can't add up to a bomb.
  let inflated = 0;
  const budgeted = async (entry: ZipEntry): Promise<Buffer | null> => {
    const room = MAX_ARCHIVE_INFLATED_BYTES - inflated;
    if (room <= 0) return null;
    const out = await readZipEntry(buf, entry, Math.min(MAX_ENTRY_BYTES, room));
    if (out) inflated += out.length;
    return out;
  };
  return {
    buf,
    entries,
    cdOffset,
    readEntry: (entry) => budgeted(entry),
    async read(name) {
      const e = byName.get(name);
      return e ? budgeted(e) : null;
    },
  };
}

/** Load a file, refusing absurdly large inputs. */
export async function loadArtifact(targetPath: string): Promise<Buffer> {
  const stat = await fs.stat(targetPath);
  if (stat.size > MAX_FILE_BYTES) {
    throw new Error(`artifact too large to inspect (${stat.size} bytes)`);
  }
  return fs.readFile(targetPath);
}

/** Open a ZIP-family artifact from disk. */
export async function openZip(targetPath: string): Promise<ZipArchive> {
  return openZipBuffer(await loadArtifact(targetPath));
}

/**
 * Open an artifact and yield scannable {@link ScanUnit}s of extracted strings.
 * For zip-family artifacts, only the members relevant to the kind are read.
 */
export async function readArtifactUnits(
  targetPath: string,
  kind: ArtifactKind,
  opts: { includeResources?: boolean } = {},
): Promise<ScanUnit[]> {
  const buf = await loadArtifact(targetPath);

  if (kind === "pe" || kind === "macho" || kind === "elf") {
    return [{ name: path.basename(targetPath), text: extractStrings(buf) }];
  }

  // zip-family: apk / ipa / zip
  const zip = openZipBuffer(buf);
  const want =
    kind === "apk" ? INTERESTING.apk : kind === "ipa" ? INTERESTING.ipa : INTERESTING.zip;
  const units: ScanUnit[] = [];
  for (const entry of zip.entries) {
    if (entry.name.endsWith("/")) continue;
    const resource = opts.includeResources === true && RESOURCE_MEMBER.test(entry.name) && !want(entry.name);
    if (!want(entry.name) && !resource) continue;
    if (entry.uncompressedSize > (resource ? MAX_RESOURCE_BYTES : MAX_ENTRY_BYTES)) continue;
    const bytes = await zip.readEntry(entry);
    if (!bytes) continue;
    // Bundled resources are only useful as text (configs, JS bundles, plists); skip opaque blobs.
    if (resource && !looksTextual(bytes)) continue;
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
