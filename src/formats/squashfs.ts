import zlib from "node:zlib";
import { errorMessage } from "../core/text.js";
import { decompressLz4Block, decompressLzo1x } from "./lzfast.js";
import { decompressLzmaAlone, decompressXz } from "./lzma.js";
import { DEFAULT_CARVE_LIMITS, lazy, ReadBudget, type CarveLimits, type CarvedFs, type FsEntry } from "./rootfs.js";

/**
 * SquashFS 4.0 reader (little-endian, the only layout Linux has written since
 * 2009). Walks the directory tree from the root inode and exposes each file's
 * content lazily, the way `unsquashfs` / `binwalk -e` would.
 *
 * Codecs: gzip, xz, lzma, lz4, lzo, and zstd when this Node has
 * `zstdDecompressSync` (an image with an unavailable codec is reported, not guessed at).
 */

const COMPRESSORS: Record<number, string> = { 1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd" };
const META_SIZE = 8192;
const UNCOMPRESSED_BLOCK = 0x1000000;

type Decompress = (data: Buffer, max: number) => Buffer;

function decompressorFor(name: string): Decompress | null {
  switch (name) {
    case "gzip":
      return (d, max) => zlib.inflateSync(d, { maxOutputLength: max });
    case "xz":
      return (d, max) => decompressXz(d, max);
    case "lzma":
      return (d, max) => decompressLzmaAlone(d, max);
    case "lz4":
      return (d, max) => decompressLz4Block(d, max);
    case "lzo":
      return (d, max) => decompressLzo1x(d, max);
    case "zstd": {
      const z = (zlib as unknown as { zstdDecompressSync?: (b: Buffer, o?: object) => Buffer }).zstdDecompressSync;
      return z ? (d, max) => z(d, { maxOutputLength: max }) : null;
    }
    default:
      return null;
  }
}

interface Super {
  inodes: number;
  blockSize: number;
  fragments: number;
  compression: string;
  rootRef: bigint;
  bytesUsed: number;
  inodeTable: number;
  dirTable: number;
  fragTable: number;
}

function readSuper(fs: Buffer): Super | null {
  if (fs.length < 96 || fs.toString("latin1", 0, 4) !== "hsqs") return null;
  if (fs.readUInt16LE(28) !== 4) return null;
  const blockSize = fs.readUInt32LE(12);
  if (blockSize < 4096 || blockSize > 1 << 20 || (blockSize & (blockSize - 1)) !== 0) return null;
  const n = (o: number) => Number(fs.readBigUInt64LE(o));
  return {
    inodes: fs.readUInt32LE(4),
    blockSize,
    fragments: fs.readUInt32LE(16),
    compression: COMPRESSORS[fs.readUInt16LE(20)] ?? `unknown(${fs.readUInt16LE(20)})`,
    rootRef: fs.readBigUInt64LE(32),
    bytesUsed: n(40),
    inodeTable: n(64),
    dirTable: n(72),
    fragTable: n(80),
  };
}

/** True when `buf` at `at` holds a plausible SquashFS 4 superblock. */
export function isSquashfs(buf: Buffer, at = 0): boolean {
  return readSuper(buf.subarray(at, at + 96)) !== null;
}

class Reader {
  private meta = new Map<number, { data: Buffer; next: number }>();
  constructor(
    readonly fs: Buffer,
    readonly sb: Super,
    private decompress: Decompress,
  ) {}

  /** One metadata block at absolute offset `at`: its bytes and the offset of the next block. */
  metaBlock(at: number): { data: Buffer; next: number } {
    let hit = this.meta.get(at);
    if (hit) return hit;
    if (at + 2 > this.fs.length) throw new Error("metadata block out of range");
    const hdr = this.fs.readUInt16LE(at);
    const size = hdr & 0x7fff;
    const raw = this.fs.subarray(at + 2, at + 2 + size);
    if (raw.length !== size) throw new Error("truncated metadata block");
    const data = hdr & 0x8000 ? raw : this.decompress(raw, META_SIZE);
    hit = { data, next: at + 2 + size };
    this.meta.set(at, hit);
    return hit;
  }

  /** Read `n` bytes of a metadata stream that starts at block `block`, offset `off`. */
  metaRead(block: number, off: number, n: number): { data: Buffer; block: number; off: number } {
    const parts: Buffer[] = [];
    let got = 0;
    while (got < n) {
      const { data, next } = this.metaBlock(block);
      if (off >= data.length) {
        if (data.length === 0) throw new Error("empty metadata block");
        off -= data.length;
        block = next;
        continue;
      }
      const take = Math.min(n - got, data.length - off);
      parts.push(data.subarray(off, off + take));
      got += take;
      off += take;
      if (off === data.length) {
        block = next;
        off = 0;
      }
    }
    return { data: parts.length === 1 ? parts[0] : Buffer.concat(parts), block, off };
  }

  dataBlock(at: number, entry: number, expected: number): Buffer {
    const size = entry & ~UNCOMPRESSED_BLOCK & 0xffffff;
    if (size === 0) return Buffer.alloc(expected); // sparse
    const raw = this.fs.subarray(at, at + size);
    if (raw.length !== size) throw new Error("data block out of range");
    return entry & UNCOMPRESSED_BLOCK ? raw : this.decompress(raw, this.sb.blockSize);
  }

  private fragCache = new Map<number, Buffer>();
  fragment(index: number): Buffer {
    let hit = this.fragCache.get(index);
    if (hit) return hit;
    if (index >= this.sb.fragments) throw new Error("fragment index out of range");
    const ptrAt = this.sb.fragTable + Math.floor(index / 512) * 8;
    if (ptrAt + 8 > this.fs.length) throw new Error("fragment table out of range");
    const block = Number(this.fs.readBigUInt64LE(ptrAt));
    const { data } = this.metaRead(block, (index % 512) * 16, 16);
    const start = Number(data.readBigUInt64LE(0));
    hit = this.dataBlock(start, data.readUInt32LE(8), this.sb.blockSize);
    this.fragCache.set(index, hit);
    return hit;
  }
}

interface Inode {
  type: number;
  mode: number;
  // dir
  dirBlock?: number;
  dirOffset?: number;
  dirSize?: number;
  // file
  blocksStart?: number;
  fileSize?: number;
  fragIndex?: number;
  fragOffset?: number;
  blockSizes?: number[];
  // symlink
  target?: string;
}

function readInode(r: Reader, ref: bigint): Inode {
  const block = r.sb.inodeTable + Number(ref >> 16n);
  const off = Number(ref & 0xffffn);
  const head = r.metaRead(block, off, 16);
  const type = head.data.readUInt16LE(0);
  const mode = head.data.readUInt16LE(2) & 0o7777;
  const next = (n: number) => {
    const res = r.metaRead(head.block, head.off, n);
    head.block = res.block;
    head.off = res.off;
    return res.data;
  };
  switch (type) {
    case 1: {
      const d = next(16);
      return { type, mode, dirBlock: d.readUInt32LE(0), dirSize: d.readUInt16LE(8), dirOffset: d.readUInt16LE(10) };
    }
    case 8: {
      const d = next(24);
      return { type, mode, dirSize: d.readUInt32LE(4), dirBlock: d.readUInt32LE(8), dirOffset: d.readUInt16LE(18) };
    }
    case 2:
    case 9: {
      const d = type === 2 ? next(16) : next(40);
      const blocksStart = type === 2 ? d.readUInt32LE(0) : Number(d.readBigUInt64LE(0));
      const fragIndex = type === 2 ? d.readUInt32LE(4) : d.readUInt32LE(28);
      const fragOffset = type === 2 ? d.readUInt32LE(8) : d.readUInt32LE(32);
      const fileSize = type === 2 ? d.readUInt32LE(12) : Number(d.readBigUInt64LE(8));
      const hasFrag = fragIndex !== 0xffffffff;
      const count = hasFrag ? Math.floor(fileSize / r.sb.blockSize) : Math.ceil(fileSize / r.sb.blockSize);
      if (count > 1 << 20) throw new Error("implausible block count");
      const sizes = next(count * 4);
      const blockSizes: number[] = [];
      for (let i = 0; i < count; i++) blockSizes.push(sizes.readUInt32LE(i * 4));
      return { type, mode, blocksStart, fileSize, fragIndex: hasFrag ? fragIndex : undefined, fragOffset, blockSizes };
    }
    case 3:
    case 10: {
      const d = next(8);
      const len = d.readUInt32LE(4);
      if (len > 4096) throw new Error("implausible symlink length");
      return { type, mode, target: next(len).toString("utf8") };
    }
    default:
      return { type, mode };
  }
}

function readFile(r: Reader, ino: Inode): Buffer {
  const size = ino.fileSize!;
  const parts: Buffer[] = [];
  let at = ino.blocksStart!;
  let remaining = size;
  for (const entry of ino.blockSizes!) {
    const want = Math.min(r.sb.blockSize, remaining);
    const block = r.dataBlock(at, entry, want);
    parts.push(block.subarray(0, want));
    remaining -= want;
    at += entry & ~UNCOMPRESSED_BLOCK & 0xffffff;
  }
  if (ino.fragIndex !== undefined && remaining > 0) {
    const frag = r.fragment(ino.fragIndex);
    parts.push(frag.subarray(ino.fragOffset!, ino.fragOffset! + remaining));
  }
  const out = Buffer.concat(parts);
  if (out.length !== size) throw new Error("short file read");
  return out;
}

interface DirEntry {
  name: string;
  ref: bigint;
}

function readDir(r: Reader, ino: Inode): DirEntry[] {
  const total = (ino.dirSize ?? 0) - 3; // size counts "." and ".."
  if (total <= 0) return [];
  const { data } = r.metaRead(r.sb.dirTable + ino.dirBlock!, ino.dirOffset!, total);
  const out: DirEntry[] = [];
  let p = 0;
  while (p + 12 <= data.length) {
    const count = data.readUInt32LE(p) + 1;
    const start = data.readUInt32LE(p + 4);
    p += 12;
    if (count > 256) throw new Error("bad directory header");
    for (let i = 0; i < count && p + 8 <= data.length; i++) {
      const offset = data.readUInt16LE(p);
      const nameLen = data.readUInt16LE(p + 6) + 1;
      const name = data.toString("utf8", p + 8, p + 8 + nameLen);
      p += 8 + nameLen;
      if (!name || name.includes("/") || name === "." || name === "..") continue;
      out.push({ name, ref: (BigInt(start) << 16n) | BigInt(offset) });
    }
  }
  return out;
}

/** Read the SquashFS that starts at `offset` of `image`. Never throws: problems land in `error`. */
export function readSquashfs(image: Buffer, offset = 0, limits: CarveLimits = DEFAULT_CARVE_LIMITS): CarvedFs {
  const head = image.subarray(offset);
  const result: CarvedFs = { kind: "SquashFS", offset, compression: "unknown", entries: [], truncated: false };
  if (head.toString("latin1", 0, 4) === "sqsh") {
    result.error = "big-endian / pre-4.0 SquashFS is not supported";
    return result;
  }
  const sb = readSuper(head);
  if (!sb) {
    result.error = "not a SquashFS 4.0 superblock";
    return result;
  }
  result.compression = sb.compression;
  const decompress = decompressorFor(sb.compression);
  if (!decompress) {
    result.error = `${sb.compression} compression is not supported by this reader`;
    return result;
  }
  const fs = head.subarray(0, Math.min(head.length, sb.bytesUsed));
  const r = new Reader(fs, sb, decompress);

  const budget = new ReadBudget(limits);
  const seen = new Set<string>();
  const walk = (dirPath: string, ino: Inode, depth: number) => {
    if (depth > 64) return;
    for (const e of readDir(r, ino)) {
      if (result.entries.length >= limits.maxEntries) {
        result.truncated = true;
        return;
      }
      const key = e.ref.toString();
      const child = readInode(r, e.ref);
      const p = `${dirPath === "/" ? "" : dirPath}/${e.name}`;
      const isDir = child.type === 1 || child.type === 8;
      const isFile = child.type === 2 || child.type === 9;
      const entry: FsEntry = {
        path: p,
        type: isDir ? "dir" : isFile ? "file" : child.target !== undefined ? "symlink" : "other",
        mode: child.mode,
        size: isFile ? child.fileSize! : child.target?.length ?? 0,
        target: child.target,
        read: isFile && child.fileSize! <= limits.maxFileBytes ? lazy(() => readFile(r, child), budget, child.fileSize!) : () => null,
      };
      result.entries.push(entry);
      if (isDir && !seen.has(key)) {
        seen.add(key);
        walk(p, child, depth + 1);
      }
    }
  };
  try {
    walk("/", readInode(r, sb.rootRef), 0);
  } catch (err) {
    result.error = errorMessage(err);
  }
  return result;
}
