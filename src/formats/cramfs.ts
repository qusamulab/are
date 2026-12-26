import zlib from "node:zlib";
import { errorMessage } from "../core/text.js";
import { DEFAULT_CARVE_LIMITS, entryType, lazy, ReadBudget, type CarveLimits, type CarvedFs, type FsEntry } from "./rootfs.js";

/**
 * CramFS reader (little-endian; the layout `mkcramfs` writes on every common
 * embedded target). Each file is a table of block-end pointers followed by
 * zlib-compressed 4 KiB pages. Supports the extended block-pointer format
 * (uncompressed / direct blocks) used by XIP-capable images.
 *
 * Layout reference: linux/include/uapi/linux/cramfs_fs.h.
 */

const MAGIC = 0x28cd3d45;
const SIGNATURE = "Compressed ROMFS";
const PAGE = 4096;
const FLAG_EXT_BLOCK_POINTERS = 0x00000800;
const BLK_FLAG_UNCOMPRESSED = 0x80000000;
const BLK_FLAG_DIRECT_PTR = 0x40000000;
const BLK_MASK = 0x3fffffff;

interface Inode {
  mode: number;
  size: number;
  nameLen: number;
  offset: number;
}

function readInode(fs: Buffer, at: number): Inode {
  if (at + 12 > fs.length) throw new Error("inode out of range");
  const w1 = fs.readUInt32LE(at + 4);
  const w2 = fs.readUInt32LE(at + 8);
  return { mode: fs.readUInt16LE(at), size: w1 & 0xffffff, nameLen: (w2 & 0x3f) * 4, offset: (w2 >>> 6) * 4 };
}

/** True when `buf` at `at` holds a little-endian CramFS superblock. */
export function isCramfs(buf: Buffer, at = 0): boolean {
  return at + 64 <= buf.length && buf.readUInt32LE(at) === MAGIC && buf.toString("latin1", at + 16, at + 32) === SIGNATURE;
}

function readFile(fs: Buffer, ino: Inode, extended: boolean): Buffer {
  const blocks = Math.ceil(ino.size / PAGE);
  const table = ino.offset;
  if (table + blocks * 4 > fs.length) throw new Error("block table out of range");
  const parts: Buffer[] = [];
  let prevEnd = table + blocks * 4;
  let remaining = ino.size;
  for (let i = 0; i < blocks; i++) {
    const want = Math.min(PAGE, remaining);
    const ptr = fs.readUInt32LE(table + i * 4);
    const uncompressed = extended && (ptr & BLK_FLAG_UNCOMPRESSED) !== 0;
    const direct = extended && (ptr & BLK_FLAG_DIRECT_PTR) !== 0;
    let start: number;
    let end: number;
    if (direct) {
      start = (ptr & BLK_MASK) << 2;
      if (uncompressed) end = start + want;
      else {
        if (start + 2 > fs.length) throw new Error("block out of range");
        const len = fs.readUInt16LE(start);
        start += 2;
        end = start + len;
      }
    } else {
      start = prevEnd;
      end = extended ? ptr & BLK_MASK : ptr;
      prevEnd = end;
    }
    if (end < start || end > fs.length) throw new Error("block out of range");
    let page: Buffer;
    if (end === start) page = Buffer.alloc(want); // hole
    else if (uncompressed) page = fs.subarray(start, end);
    else page = zlib.inflateSync(fs.subarray(start, end), { maxOutputLength: PAGE });
    parts.push(page.subarray(0, want));
    remaining -= want;
  }
  return Buffer.concat(parts);
}

/** Read the CramFS that starts at `offset` of `image`. Never throws: problems land in `error`. */
export function readCramfs(image: Buffer, offset = 0, limits: CarveLimits = DEFAULT_CARVE_LIMITS): CarvedFs {
  const result: CarvedFs = { kind: "CramFS", offset, compression: "zlib", entries: [], truncated: false };
  if (offset + 4 <= image.length && image.readUInt32BE(offset) === MAGIC) {
    result.error = "big-endian CramFS is not supported";
    return result;
  }
  if (!isCramfs(image, offset)) {
    result.error = "not a CramFS superblock";
    return result;
  }
  const size = image.readUInt32LE(offset + 4);
  const flags = image.readUInt32LE(offset + 8);
  const fs = image.subarray(offset, size >= 76 ? Math.min(image.length, offset + size) : image.length);
  const extended = (flags & FLAG_EXT_BLOCK_POINTERS) !== 0;

  const budget = new ReadBudget(limits);
  const visited = new Set<number>();
  const walk = (dirPath: string, dir: Inode, depth: number) => {
    // Empty directories carry no entries (and often offset 0): nothing to walk or guard.
    if (depth > 64 || dir.size === 0 || visited.has(dir.offset)) return;
    visited.add(dir.offset);
    let at = dir.offset;
    const end = dir.offset + dir.size;
    while (at + 12 <= end) {
      if (result.entries.length >= limits.maxEntries) {
        result.truncated = true;
        return;
      }
      const ino = readInode(fs, at);
      const rawName = fs.subarray(at + 12, at + 12 + ino.nameLen);
      const nul = rawName.indexOf(0);
      const name = rawName.toString("utf8", 0, nul === -1 ? rawName.length : nul);
      at += 12 + ino.nameLen;
      if (!name || name.includes("/") || name === "." || name === "..") continue;
      const p = `${dirPath === "/" ? "" : dirPath}/${name}`;
      const type = entryType(ino.mode);
      const entry: FsEntry = {
        path: p,
        type,
        mode: ino.mode & 0o7777,
        size: ino.size,
        read: type === "file" && ino.size <= limits.maxFileBytes ? lazy(() => readFile(fs, ino, extended), budget, ino.size) : () => null,
      };
      if (type === "symlink") {
        try {
          entry.target = readFile(fs, ino, extended).toString("utf8");
        } catch {
          /* unreadable link target: keep the entry */
        }
      }
      result.entries.push(entry);
      if (type === "dir") walk(p, ino, depth + 1);
    }
  };
  try {
    walk("/", readInode(fs, 64), 0);
  } catch (err) {
    result.error = errorMessage(err);
  }
  return result;
}
