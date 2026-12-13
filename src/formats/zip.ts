import { promises as fs } from "node:fs";
import zlib from "node:zlib";
import { promisify } from "node:util";

/**
 * Minimal, dependency-free ZIP reader (APK/AAB/IPA/HAP/asar-in-zip are all
 * ZIPs). Supports stored + deflate and ZIP64, with zip-bomb guards: a per-entry
 * output cap, an archive-wide inflation budget and an entry-count limit.
 */

const inflateRaw = promisify(zlib.inflateRaw);

/** Refuse absurdly large inputs outright. */
export const MAX_FILE_BYTES = 600 * 1024 * 1024;
/** Skip giant members. */
export const MAX_ENTRY_BYTES = 64 * 1024 * 1024;
/** Total decompressed bytes one archive may yield, and max central-directory entries (zip-bomb guards). */
export const MAX_ARCHIVE_INFLATED_BYTES = 1024 * 1024 * 1024;
export const MAX_ARCHIVE_ENTRIES = 200_000;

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
  // Only the first read of an entry counts: modules sharing one archive within
  // a scan session re-read the same members, which inflates nothing new.
  let inflated = 0;
  const admitted = new WeakSet<ZipEntry>();
  const budgeted = async (entry: ZipEntry): Promise<Buffer | null> => {
    if (admitted.has(entry)) return readZipEntry(buf, entry, MAX_ENTRY_BYTES);
    const room = MAX_ARCHIVE_INFLATED_BYTES - inflated;
    if (room <= 0) return null;
    const out = await readZipEntry(buf, entry, Math.min(MAX_ENTRY_BYTES, room));
    if (out) {
      inflated += out.length;
      admitted.add(entry);
    }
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
