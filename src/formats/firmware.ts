import { isCramfs, readCramfs } from "./cramfs.js";
import { isJffs2, jffs2End, readJffs2 } from "./jffs2.js";
import { sniffFirmwareHeader } from "./magic.js";
import { DEFAULT_CARVE_LIMITS, type CarveLimits, type CarvedFs } from "./rootfs.js";
import { isSquashfs, readSquashfs } from "./squashfs.js";
import { isUbi, readUbi, ubiEnd } from "./ubi.js";
import { isUbifs, readUbifs, ubifsEnd } from "./ubifs.js";

/**
 * Firmware image decoding and layout facts.
 *
 * Embedded images arrive as raw flash dumps, Intel HEX / S-record text or UF2
 * blocks. This normalises them to the bytes that end up in flash and computes
 * the facts an analyst's first `binwalk -E` pass would: how much of the image
 * is readable plaintext versus high-entropy (encrypted or compressed), and
 * which well-known filesystems/containers are sitting in it waiting to be
 * carved out.
 */

export interface DecodedFirmware {
  /** The flash bytes (decoded from HEX/S-record/UF2 when applicable). */
  image: Buffer;
  /** Encoding the input arrived in. */
  encoding: "raw" | "intel-hex" | "srec" | "uf2";
}

const MAX_DECODED = 256 * 1024 * 1024;

/** Decode Intel HEX (record types 00/02/04 honoured; addresses are packed densely). */
function decodeIntelHex(text: string): Buffer | null {
  const chunks: { addr: number; data: Buffer }[] = [];
  let base = 0;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    if (!line.startsWith(":") || line.length < 11) return null;
    const bytes = Buffer.from(line.slice(1), "hex");
    const len = bytes[0];
    if (bytes.length < len + 5) return null;
    const addr = bytes.readUInt16BE(1);
    const type = bytes[3];
    const data = bytes.subarray(4, 4 + len);
    if (type === 0x00) chunks.push({ addr: base + addr, data });
    else if (type === 0x01) break;
    else if (type === 0x02) base = data.readUInt16BE(0) * 16;
    else if (type === 0x04) base = data.readUInt16BE(0) * 65536;
  }
  return packChunks(chunks);
}

/** Decode Motorola S-records (S1/S2/S3 data). */
function decodeSrec(text: string): Buffer | null {
  const chunks: { addr: number; data: Buffer }[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    if (!/^S[0-9]/.test(line)) return null;
    const type = line[1];
    const bytes = Buffer.from(line.slice(2), "hex");
    const addrLen = type === "1" ? 2 : type === "2" ? 3 : type === "3" ? 4 : 0;
    if (!addrLen) continue;
    const count = bytes[0];
    if (bytes.length < count + 1) return null;
    const addr = bytes.readUIntBE(1, addrLen);
    chunks.push({ addr, data: bytes.subarray(1 + addrLen, count) });
  }
  return packChunks(chunks);
}

/** Decode UF2: 512-byte blocks, each carrying up to 476 payload bytes. */
function decodeUf2(buf: Buffer): Buffer | null {
  const chunks: { addr: number; data: Buffer }[] = [];
  for (let off = 0; off + 512 <= buf.length; off += 512) {
    if (buf.readUInt32LE(off) !== 0x0a324655 || buf.readUInt32LE(off + 4) !== 0x9e5d5157) return null;
    const addr = buf.readUInt32LE(off + 12);
    const size = Math.min(buf.readUInt32LE(off + 16), 476);
    chunks.push({ addr, data: buf.subarray(off + 32, off + 32 + size) });
  }
  return packChunks(chunks);
}

/** Order chunks by address and concatenate (gaps are dropped: we analyse content, not layout). */
function packChunks(chunks: { addr: number; data: Buffer }[]): Buffer | null {
  if (chunks.length === 0) return null;
  chunks.sort((a, b) => a.addr - b.addr);
  let total = 0;
  const parts: Buffer[] = [];
  for (const c of chunks) {
    total += c.data.length;
    if (total > MAX_DECODED) break;
    parts.push(c.data);
  }
  return Buffer.concat(parts);
}

/** Normalise any supported firmware encoding to flash bytes. */
export function decodeFirmware(buf: Buffer): DecodedFirmware {
  const head = buf.toString("latin1", 0, Math.min(buf.length, 16));
  if (head.startsWith(":")) {
    const image = decodeIntelHex(buf.toString("latin1"));
    if (image) return { image, encoding: "intel-hex" };
  }
  if (/^S[0-9]/.test(head)) {
    const image = decodeSrec(buf.toString("latin1"));
    if (image) return { image, encoding: "srec" };
  }
  if (head.startsWith("UF2\n")) {
    const image = decodeUf2(buf);
    if (image) return { image, encoding: "uf2" };
  }
  return { image: buf, encoding: "raw" };
}

/** Shannon entropy of a byte range, in bits per byte (0–8). */
export function shannonEntropy(buf: Buffer, start = 0, end = buf.length): number {
  const n = end - start;
  if (n <= 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = start; i < end; i++) counts[buf[i]]++;
  let h = 0;
  for (const c of counts) {
    if (!c) continue;
    const p = c / n;
    h -= p * Math.log2(p);
  }
  return h;
}

export interface EntropyProfile {
  blockSize: number;
  blocks: number;
  /** Fraction of non-blank blocks at ≥ 7.2 bits/byte (encrypted or compressed). */
  highRatio: number;
  /** Fraction of non-blank blocks below 6.0 bits/byte (code/data an analyst can read). */
  lowRatio: number;
  /** Mean entropy across non-blank blocks. */
  mean: number;
}

/** Erased flash (0xFF) or zero padding carries no information either way. */
function isBlank(buf: Buffer, start: number, end: number): boolean {
  const first = buf[start];
  if (first !== 0x00 && first !== 0xff) return false;
  for (let i = start + 1; i < end; i++) if (buf[i] !== first) return false;
  return true;
}

/** Per-block entropy profile, ignoring erased/padding blocks. */
export function entropyProfile(buf: Buffer, blockSize = 4096): EntropyProfile {
  let blocks = 0;
  let high = 0;
  let low = 0;
  let sum = 0;
  for (let off = 0; off < buf.length; off += blockSize) {
    const end = Math.min(off + blockSize, buf.length);
    if (end - off < 256 || isBlank(buf, off, end)) continue;
    const h = shannonEntropy(buf, off, end);
    blocks++;
    sum += h;
    if (h >= 7.2) high++;
    else if (h < 6.0) low++;
  }
  return {
    blockSize,
    blocks,
    highRatio: blocks ? high / blocks : 0,
    lowRatio: blocks ? low / blocks : 0,
    mean: blocks ? sum / blocks : 0,
  };
}

export interface Embedded {
  offset: number;
  kind: string;
}

const SIGNATURES: { kind: string; magic: Buffer; check?: (b: Buffer, at: number) => boolean }[] = [
  { kind: "SquashFS", magic: Buffer.from("hsqs") },
  { kind: "SquashFS", magic: Buffer.from("sqsh") },
  { kind: "uImage", magic: Buffer.from([0x27, 0x05, 0x19, 0x56]) },
  { kind: "CramFS", magic: Buffer.from([0x45, 0x3d, 0xcd, 0x28]) },
  { kind: "gzip", magic: Buffer.from([0x1f, 0x8b, 0x08]) },
  { kind: "xz", magic: Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) },
  { kind: "LZMA", magic: Buffer.from([0x5d, 0x00, 0x00]), check: (b, at) => at + 13 <= b.length && b.readUInt32LE(at + 5) !== 0 && b[at + 12] === 0x00 },
  { kind: "ELF", magic: Buffer.from([0x7f, 0x45, 0x4c, 0x46]) },
  { kind: "device tree", magic: Buffer.from([0xd0, 0x0d, 0xfe, 0xed]) },
  { kind: "PEM private key", magic: Buffer.from("-----BEGIN") , check: (b, at) => /PRIVATE KEY-----/.test(b.toString("latin1", at, at + 48)) },
];

/**
 * Flash filesystems and UBI repeat their magic in every node or erase block.
 * Each is reported once, and what lies inside is its own data, which other
 * signatures must not match: a SquashFS in a UBI volume is scattered over erase
 * blocks and only readable once the volume is put back together.
 */
const FLASH_LAYOUTS: { kind: string; magics: Buffer[]; is: (b: Buffer, at: number) => boolean; end: (b: Buffer, at: number) => number }[] = [
  { kind: "UBI", magics: [Buffer.from("UBI#")], is: isUbi, end: ubiEnd },
  { kind: "UBIFS", magics: [Buffer.from([0x31, 0x18, 0x10, 0x06])], is: isUbifs, end: ubifsEnd },
  { kind: "JFFS2", magics: [Buffer.from([0x85, 0x19]), Buffer.from([0x19, 0x85])], is: isJffs2, end: jffs2End },
];

const MAX_EMBEDDED = 64;
const MAX_PER_KIND = 8;

interface Extent extends Embedded {
  end: number;
}

function findFlashLayouts(buf: Buffer): Extent[] {
  const out: Extent[] = [];
  for (const layout of FLASH_LAYOUTS) {
    let found = 0;
    for (const magic of layout.magics) {
      let at = buf.indexOf(magic);
      while (at !== -1 && found < MAX_PER_KIND) {
        const inside = out.find((e) => at >= e.offset && at < e.end);
        let next = inside?.end ?? at + 1;
        if (!inside && layout.is(buf, at)) {
          next = Math.max(next, layout.end(buf, at));
          out.push({ kind: layout.kind, offset: at, end: next });
          found++;
        }
        at = buf.indexOf(magic, next);
      }
    }
  }
  return out;
}

/** Locate well-known containers/filesystems inside an image (`binwalk`-style signature scan). */
export function findEmbedded(buf: Buffer): Embedded[] {
  const flash = findFlashLayouts(buf);
  const out: Embedded[] = flash.map(({ offset, kind }) => ({ offset, kind }));
  const header = flash.some((e) => e.offset === 0) ? null : sniffFirmwareHeader(buf);
  if (header) out.push({ offset: 0, kind: header });
  for (const sig of SIGNATURES) {
    let at = buf.indexOf(sig.magic, header ? 1 : 0);
    let perKind = 0;
    while (at !== -1 && perKind < MAX_PER_KIND && out.length < MAX_EMBEDDED) {
      const inside = flash.find((e) => at >= e.offset && at < e.end);
      if (!inside && (!sig.check || sig.check(buf, at))) {
        out.push({ offset: at, kind: sig.kind });
        perKind++;
      }
      at = buf.indexOf(sig.magic, inside?.end ?? at + 1);
    }
  }
  return out.sort((a, b) => a.offset - b.offset);
}

const MAX_CARVED_FILESYSTEMS = 8;

/** Filesystems that can be read where they are found. */
const READERS: Record<string, { is: (b: Buffer, at: number) => boolean; read: (b: Buffer, at: number, limits: CarveLimits) => CarvedFs }> = {
  SquashFS: { is: isSquashfs, read: readSquashfs },
  CramFS: { is: isCramfs, read: readCramfs },
  JFFS2: { is: isJffs2, read: readJffs2 },
  UBIFS: { is: isUbifs, read: readUbifs },
};

/**
 * Carve every SquashFS / CramFS / JFFS2 / UBIFS found in a decoded image
 * (`binwalk -e`), including those inside UBI volumes, so file-level checks can
 * run on the extracted rootfs. Filesystems that are found but can't be read
 * (unsupported codec, corruption) are returned with `error` set rather than
 * dropped: "there is a rootfs here we couldn't open" is itself worth reporting.
 */
export function carveFilesystems(image: Buffer, embedded: Embedded[] = findEmbedded(image), limits: CarveLimits = DEFAULT_CARVE_LIMITS): CarvedFs[] {
  const out: CarvedFs[] = [];
  for (const e of embedded) {
    if (e.kind === "UBI") {
      for (const volume of readUbi(image, e.offset)?.volumes ?? []) {
        for (const inner of findEmbedded(volume.data)) {
          const fs = carveOne(volume.data, inner, limits);
          if (!fs) continue;
          // Report where the UBI is: an offset inside a reassembled volume means nothing in the image.
          const volumeName = fs.offset ? `${volume.name}+0x${fs.offset.toString(16)}` : volume.name;
          out.push({ ...fs, offset: e.offset, volume: volumeName });
        }
      }
    } else {
      const fs = carveOne(image, e, limits);
      if (fs) out.push(fs);
    }
  }
  return out.slice(0, MAX_CARVED_FILESYSTEMS);
}

function carveOne(image: Buffer, e: Embedded, limits: CarveLimits): CarvedFs | null {
  const reader = READERS[e.kind];
  // Only plausible superblocks: a stray "hsqs" in random data is not a filesystem.
  return reader?.is(image, e.offset) ? reader.read(image, e.offset, limits) : null;
}
