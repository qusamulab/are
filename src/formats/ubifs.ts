import zlib from "node:zlib";
import { errorMessage } from "../core/text.js";
import { crc32Le } from "./crc32.js";
import { decompressLzo1x } from "./lzfast.js";
import { DEFAULT_CARVE_LIMITS, entryType, lazy, ReadBudget, type CarveLimits, type CarvedFs, type FsEntry } from "./rootfs.js";
import { zstdDecompress } from "./zstd.js";

/**
 * UBIFS reader, for the logical content of a UBI volume or a bare `mkfs.ubifs`
 * image. The newest master node points at the root of a B+tree whose leaves
 * locate every inode, directory entry and 4 KiB data block, so this walks the
 * index and then the directory tree from inode 1.
 *
 * It reads the last *committed* state. Changes that were only in the journal
 * when a live device was dumped are not replayed; `error` says so.
 *
 * Layout reference: linux/fs/ubifs/ubifs-media.h and key.h (little-endian).
 */

const MAGIC = 0x06101831;
const COMMON_HEADER = 24;
const CRC_SEED = 0xffffffff;
const NODE = { ino: 0, data: 1, dent: 2, superblock: 6, master: 7, index: 9 } as const;
const KEY = { ino: 0, data: 1, dent: 2 } as const;
const MASTER_LEBS = [1, 2];
const ROOT_INO = 1;
const BLOCK = 4096;
const FLAG_MASTER_DIRTY = 1;
/** Inode flag: contents (and, for a directory, its entries' names) are fscrypt-encrypted. */
const INODE_ENCRYPTED = 0x40;
const MAX_DEPTH = 64;
const CODECS: Record<number, string> = { 0: "none", 1: "lzo", 2: "zlib", 3: "zstd" };

interface Superblock {
  lebSize: number;
  lebCount: number;
  compression: string;
}

/** Length of the intact node of `type` at `at`, or 0. */
function nodeLength(buf: Buffer, at: number, type: number, minimum: number): number {
  if (at < 0 || at + COMMON_HEADER > buf.length || buf.readUInt32LE(at) !== MAGIC || buf[at + 20] !== type) return 0;
  const length = buf.readUInt32LE(at + 16);
  if (length < minimum || at + length > buf.length) return 0;
  return crc32Le(buf, CRC_SEED, at + 8, at + length) === buf.readUInt32LE(at + 4) ? length : 0;
}

function readSuperblock(buf: Buffer, at: number): Superblock | null {
  if (!nodeLength(buf, at, NODE.superblock, 4096)) return null;
  const lebSize = buf.readUInt32LE(at + 36);
  const lebCount = buf.readUInt32LE(at + 40);
  if (lebSize < 4096 || lebSize > 16 * 1024 * 1024) return null;
  const codec = buf.readUInt16LE(at + 84);
  return { lebSize, lebCount, compression: CODECS[codec] ?? `codec ${codec}` };
}

/** True when an intact UBIFS superblock starts at `at`. */
export function isUbifs(buf: Buffer, at = 0): boolean {
  return readSuperblock(buf, at) !== null;
}

/** Offset just past the UBIFS that starts at `at`. */
export function ubifsEnd(buf: Buffer, at = 0): number {
  const sb = readSuperblock(buf, at);
  return sb ? Math.min(buf.length, at + sb.lebSize * sb.lebCount) : at;
}

function decompress(codec: number, data: Buffer, size: number): Buffer {
  switch (codec) {
    case 0:
      return data;
    case 1:
      return decompressLzo1x(data, size);
    case 2:
      return zlib.inflateRawSync(data, { maxOutputLength: size });
    case 3: {
      if (!zstdDecompress) throw new Error("zstd needs a newer Node.js");
      return zstdDecompress(data, size);
    }
    default:
      throw new Error(`unsupported UBIFS compression ${codec}`);
  }
}

/** The master node with the highest commit number. */
function findMaster(fs: Buffer, lebSize: number): number {
  let best = -1;
  let bestCommit = -1n;
  for (const leb of MASTER_LEBS) {
    const end = Math.min((leb + 1) * lebSize, fs.length);
    for (let at = leb * lebSize; at + COMMON_HEADER <= end; at += 8) {
      if (fs.readUInt32LE(at) !== MAGIC || !nodeLength(fs, at, NODE.master, 64)) continue;
      const commit = fs.readBigUInt64LE(at + 32);
      if (commit >= bestCommit) {
        best = at;
        bestCommit = commit;
      }
    }
  }
  return best;
}

interface Inode {
  at: number;
  mode: number;
  size: number;
  flags: number;
}

/** What the index says is where: offsets of every inode, data block and directory entry node. */
interface Index {
  inodes: Map<number, number>;
  blocks: Map<number, { block: number; at: number }[]>;
  dirents: Map<number, number[]>;
}

function readIndex(fs: Buffer, lebSize: number, root: number): Index {
  const index: Index = { inodes: new Map(), blocks: new Map(), dirents: new Map() };
  const visited = new Set<number>();
  const append = <T>(map: Map<number, T[]>, key: number, value: T) => {
    const list = map.get(key);
    if (list) list.push(value);
    else map.set(key, [value]);
  };
  const pending = [root];
  while (pending.length) {
    const at = pending.pop()!;
    if (visited.has(at)) continue;
    visited.add(at);
    const length = nodeLength(fs, at, NODE.index, 28);
    if (!length) throw new Error(`index node at 0x${at.toString(16)} is damaged`);
    const children = fs.readUInt16LE(at + 24);
    const leaf = fs.readUInt16LE(at + 26) === 0;
    // Authenticated images append a hash to every branch, so the size varies.
    const size = children ? Math.floor((length - 28) / children) : 0;
    if (children && size < 20) throw new Error("malformed index node");
    for (let i = 0; i < children; i++) {
      const branch = at + 28 + i * size;
      const target = fs.readUInt32LE(branch) * lebSize + fs.readUInt32LE(branch + 4);
      if (!leaf) {
        pending.push(target);
        continue;
      }
      const inum = fs.readUInt32LE(branch + 12);
      const word = fs.readUInt32LE(branch + 16);
      const type = word >>> 29;
      if (type === KEY.ino) index.inodes.set(inum, target);
      else if (type === KEY.data) append(index.blocks, inum, { block: word & 0x1fffffff, at: target });
      else if (type === KEY.dent) append(index.dirents, inum, target);
    }
  }
  return index;
}

function readInode(fs: Buffer, at: number | undefined): Inode | null {
  if (at === undefined || !nodeLength(fs, at, NODE.ino, 160)) return null;
  return { at, mode: fs.readUInt32LE(at + 104), size: Number(fs.readBigUInt64LE(at + 48)), flags: fs.readUInt32LE(at + 108) };
}

/** Assemble a file from its data blocks; missing blocks are holes. */
function readFile(fs: Buffer, size: number, blocks: { block: number; at: number }[]): Buffer {
  const out = Buffer.alloc(size);
  for (const { block, at } of blocks) {
    const length = nodeLength(fs, at, NODE.data, 48);
    if (!length) throw new Error("damaged data node");
    const plain = fs.readUInt32LE(at + 40);
    if (plain > BLOCK) throw new Error("implausible data node size");
    if (block * BLOCK >= size) continue; // truncated away since
    decompress(fs.readUInt16LE(at + 44), fs.subarray(at + 48, at + length), plain).copy(out, block * BLOCK, 0, plain);
  }
  return out;
}

/** Read the UBIFS that starts at `offset` of `image`. Never throws: problems land in `error`. */
export function readUbifs(image: Buffer, offset = 0, limits: CarveLimits = DEFAULT_CARVE_LIMITS): CarvedFs {
  const result: CarvedFs = { kind: "UBIFS", offset, compression: "none", entries: [], truncated: false };
  const sb = readSuperblock(image, offset);
  if (!sb) {
    result.error = "not a UBIFS superblock";
    return result;
  }
  result.compression = sb.compression;
  const fs = image.subarray(offset, ubifsEnd(image, offset));

  try {
    const master = findMaster(fs, sb.lebSize);
    if (master === -1) throw new Error("no intact master node");
    const index = readIndex(fs, sb.lebSize, fs.readUInt32LE(master + 48) * sb.lebSize + fs.readUInt32LE(master + 52));
    const budget = new ReadBudget(limits);
    const visited = new Set<number>();
    let encrypted = false;
    let damaged = 0;

    const walk = (dirPath: string, id: number, depth: number) => {
      if (depth > MAX_DEPTH || visited.has(id)) return;
      visited.add(id);
      const namesEncrypted = ((readInode(fs, index.inodes.get(id))?.flags ?? 0) & INODE_ENCRYPTED) !== 0;
      for (const at of index.dirents.get(id) ?? []) {
        const length = nodeLength(fs, at, NODE.dent, 56);
        if (!length) {
          damaged++;
          continue;
        }
        const inum = Number(fs.readBigUInt64LE(at + 40));
        const raw = fs.subarray(at + 56, Math.min(at + length, at + 56 + fs.readUInt16LE(at + 50)));
        const name = namesEncrypted ? `encrypted-${raw.toString("hex")}` : raw.toString("utf8");
        if (inum === 0 || !name || name.includes("/") || name === "." || name === "..") continue;
        const ino = readInode(fs, index.inodes.get(inum));
        if (!ino) {
          damaged++;
          continue;
        }
        if (result.entries.length >= limits.maxEntries) {
          result.truncated = true;
          return;
        }
        const p = `${dirPath}/${name}`;
        const type = entryType(ino.mode);
        const locked = (ino.flags & INODE_ENCRYPTED) !== 0;
        encrypted ||= locked;
        const readable = type === "file" && !locked && ino.size <= limits.maxFileBytes;
        const entry: FsEntry = {
          path: p,
          type,
          mode: ino.mode & 0o7777,
          size: type === "dir" ? 0 : ino.size,
          read: readable ? lazy(() => readFile(fs, ino.size, index.blocks.get(inum) ?? []), budget, ino.size) : () => null,
        };
        if (type === "symlink" && !locked) {
          entry.target = fs.toString("utf8", ino.at + 160, Math.min(fs.length, ino.at + 160 + fs.readUInt32LE(ino.at + 112)));
        }
        result.entries.push(entry);
        if (type === "dir") walk(p, inum, depth + 1);
      }
    };
    walk("", ROOT_INO, 0);

    const notes: string[] = [];
    if (fs.readUInt32LE(master + 40) & FLAG_MASTER_DIRTY) notes.push("not cleanly unmounted; changes since the last commit are not included");
    if (encrypted) notes.push("some files are fscrypt-encrypted");
    if (damaged) notes.push(`${damaged} damaged entr${damaged === 1 ? "y" : "ies"} skipped`);
    if (result.entries.length === 0) notes.unshift("empty filesystem");
    if (notes.length) result.error = notes.join("; ");
  } catch (err) {
    result.error = errorMessage(err);
  }
  return result;
}
