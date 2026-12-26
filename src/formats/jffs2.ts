import zlib from "node:zlib";
import { errorMessage } from "../core/text.js";
import { crc32Le } from "./crc32.js";
import { decompressLzo1x } from "./lzfast.js";
import { DEFAULT_CARVE_LIMITS, entryType, lazy, ReadBudget, type CarveLimits, type CarvedFs, type FsEntry } from "./rootfs.js";

/**
 * JFFS2 reader, either endianness (big-endian MIPS routers are common).
 *
 * JFFS2 has no superblock: the filesystem *is* a log of CRC-protected nodes
 * scattered over erase blocks. A directory entry node links a name to an inode
 * number, an inode node carries metadata plus one compressed range of the
 * file, and for both the highest version wins. So this scans for nodes,
 * replays them, then walks the tree from inode 1.
 *
 * Layout reference: linux/include/uapi/linux/jffs2.h.
 */

const MAGIC = 0x1985;
const HEADER = 12;
/** Cleared in a node type when the node has been superseded; the header CRC is computed with it set. */
const ACCURATE = 0x2000;
const DIRENT = 0xe001;
const INODE = 0xe002;
const DIRENT_SIZE = 40;
const INODE_SIZE = 68;
const ROOT_INO = 1;
/** Free space inside an erase block is blank; a longer stretch without a node ends the filesystem. */
const MAX_GAP = 1024 * 1024;
/** A data node holds at most one page, and no Linux page is larger than this. */
const MAX_NODE_DATA = 64 * 1024;
const MAX_DEPTH = 64;

const CODECS: Record<number, string> = { 0: "none", 1: "zero", 2: "rtime", 3: "rubinmips", 4: "copy", 5: "dynrubin", 6: "zlib", 7: "lzo", 8: "lzma" };
/** Codecs that leave the data as it is, so they say nothing about compression. */
const PLAIN = new Set([0, 1, 4]);

/** Endian-aware view of the flash bytes. */
interface Flash {
  buf: Buffer;
  bigEndian: boolean;
  u16(at: number): number;
  u32(at: number): number;
}

function flash(buf: Buffer, bigEndian: boolean): Flash {
  return bigEndian
    ? { buf, bigEndian, u16: (at) => buf.readUInt16BE(at), u32: (at) => buf.readUInt32BE(at) }
    : { buf, bigEndian, u16: (at) => buf.readUInt16LE(at), u32: (at) => buf.readUInt32LE(at) };
}

interface NodeHeader {
  type: number;
  length: number;
  /** False for a node that a later one superseded. */
  live: boolean;
}

/** The node at `at`, or null when there is no intact header there. */
function nodeAt(f: Flash, at: number): NodeHeader | null {
  if (at + HEADER > f.buf.length || f.u16(at) !== MAGIC) return null;
  const type = f.u16(at + 2);
  const length = f.u32(at + 4);
  if (length < HEADER || at + length > f.buf.length) return null;
  const head = Buffer.from(f.buf.subarray(at, at + 8));
  // Restore the "accurate" bit, which lives in the high byte of the type.
  head[f.bigEndian ? 2 : 3] |= ACCURATE >>> 8;
  if (crc32Le(head, 0) !== f.u32(at + 8)) return null;
  return { type: type | ACCURATE, length, live: (type & ACCURATE) !== 0 };
}

function openAt(buf: Buffer, at: number): Flash | null {
  if (at + HEADER > buf.length) return null;
  const f = flash(buf, buf[at] === 0x19);
  return nodeAt(f, at) ? f : null;
}

/** True when an intact JFFS2 node (either endianness) starts at `at`. */
export function isJffs2(buf: Buffer, at = 0): boolean {
  return openAt(buf, at) !== null;
}

/** Visit every node from `offset`; returns the end of the last one. */
function scanNodes(f: Flash, offset: number, visit: (at: number, node: NodeHeader) => void): number {
  let at = offset;
  let end = offset;
  while (at + HEADER <= f.buf.length && at - end <= MAX_GAP) {
    const node = nodeAt(f, at);
    if (!node) {
      at += 4;
      continue;
    }
    visit(at, node);
    end = at + node.length;
    at += (node.length + 3) & ~3; // nodes are 4-byte aligned
  }
  return end;
}

/** Offset just past the JFFS2 that starts at `at`. */
export function jffs2End(buf: Buffer, at = 0): number {
  const f = openAt(buf, at);
  return f ? scanNodes(f, at, () => {}) : at;
}

/** Kernel `jffs2_rtime_decompress`: each byte is followed by a run copied from after its previous occurrence. */
function decompressRtime(input: Buffer, size: number): Buffer {
  const out = Buffer.alloc(size);
  const positions = new Uint32Array(256);
  let ip = 0;
  let op = 0;
  while (op < size) {
    if (ip + 2 > input.length) throw new Error("rtime: truncated input");
    const value = input[ip++];
    out[op++] = value;
    let repeat = input[ip++];
    let from = positions[value];
    positions[value] = op;
    if (op + repeat > size) throw new Error("rtime: output overrun");
    while (repeat-- > 0) out[op++] = out[from++];
  }
  return out;
}

function decompress(codec: number, data: Buffer, size: number): Buffer {
  switch (codec) {
    case 0:
    case 4:
      return data;
    case 1:
      return Buffer.alloc(size);
    case 2:
      return decompressRtime(data, size);
    case 6:
      return zlib.inflateSync(data, { maxOutputLength: Math.max(size, 1) });
    case 7:
      return decompressLzo1x(data, size);
    default:
      throw new Error(`unsupported JFFS2 compression ${CODECS[codec] ?? codec}`);
  }
}

interface Fragment {
  version: number;
  at: number;
  offset: number;
  csize: number;
  dsize: number;
  codec: number;
}

interface Inode {
  version: number;
  mode: number;
  size: number;
  fragments: Fragment[];
}

interface Dirent {
  version: number;
  /** 0 records a deletion. */
  ino: number;
}

/** Replay an inode's data nodes, oldest first; later ones overwrite, gaps read as zeros. */
function readFile(f: Flash, ino: Inode): Buffer {
  const out = Buffer.alloc(ino.size);
  for (const frag of [...ino.fragments].sort((a, b) => a.version - b.version)) {
    if (frag.offset >= ino.size) continue; // truncated away since
    const start = frag.at + INODE_SIZE;
    const data = f.buf.subarray(start, start + frag.csize);
    if (frag.dsize > MAX_NODE_DATA) throw new Error("implausible node size");
    if (crc32Le(data, 0) !== f.u32(frag.at + 60)) throw new Error("data CRC mismatch");
    decompress(frag.codec, data, frag.dsize).copy(out, frag.offset, 0, frag.dsize);
  }
  return out;
}

/** Read the JFFS2 whose first node is at `offset`. Never throws: problems land in `error`. */
export function readJffs2(image: Buffer, offset = 0, limits: CarveLimits = DEFAULT_CARVE_LIMITS): CarvedFs {
  const result: CarvedFs = { kind: "JFFS2", offset, compression: "none", entries: [], truncated: false };
  const f = openAt(image, offset);
  if (!f) {
    result.error = "not a JFFS2 node";
    return result;
  }

  const inodes = new Map<number, Inode>();
  const dirs = new Map<number, Map<string, Dirent>>();
  const codecs = new Set<number>();

  scanNodes(f, offset, (at, node) => {
    if (!node.live) return;
    if (node.type === INODE && node.length >= INODE_SIZE) {
      if (crc32Le(f.buf, 0, at, at + 60) !== f.u32(at + 64)) return;
      const version = f.u32(at + 16);
      const frag: Fragment = { version, at, offset: f.u32(at + 44), csize: f.u32(at + 48), dsize: f.u32(at + 52), codec: f.buf[at + 56] };
      if (INODE_SIZE + frag.csize > node.length) return;
      const id = f.u32(at + 12);
      let ino = inodes.get(id);
      if (!ino) inodes.set(id, (ino = { version: -1, mode: 0, size: 0, fragments: [] }));
      if (version > ino.version) {
        ino.version = version;
        ino.mode = f.u32(at + 20);
        ino.size = f.u32(at + 28);
      }
      if (frag.dsize) ino.fragments.push(frag);
      if (!PLAIN.has(frag.codec)) codecs.add(frag.codec);
    } else if (node.type === DIRENT && node.length >= DIRENT_SIZE) {
      if (crc32Le(f.buf, 0, at, at + 32) !== f.u32(at + 32)) return;
      const raw = f.buf.subarray(at + DIRENT_SIZE, at + Math.min(node.length, DIRENT_SIZE + f.buf[at + 28]));
      if (crc32Le(raw, 0) !== f.u32(at + 36)) return;
      const parent = f.u32(at + 12);
      const version = f.u32(at + 16);
      let dir = dirs.get(parent);
      if (!dir) dirs.set(parent, (dir = new Map()));
      const name = raw.toString("utf8");
      if (version >= (dir.get(name)?.version ?? 0)) dir.set(name, { version, ino: f.u32(at + 20) });
    }
  });
  if (codecs.size) result.compression = [...codecs].sort((a, b) => a - b).map((c) => CODECS[c] ?? `codec ${c}`).join("/");

  const budget = new ReadBudget(limits);
  const visited = new Set<number>();
  const walk = (dirPath: string, id: number, depth: number) => {
    if (depth > MAX_DEPTH || visited.has(id)) return;
    visited.add(id);
    for (const [name, dirent] of dirs.get(id) ?? []) {
      if (dirent.ino === 0 || !name || name.includes("/") || name === "." || name === "..") continue;
      const ino = inodes.get(dirent.ino);
      if (!ino) continue; // the name survived but its inode didn't
      if (result.entries.length >= limits.maxEntries) {
        result.truncated = true;
        return;
      }
      const p = `${dirPath}/${name}`;
      const type = entryType(ino.mode);
      const entry: FsEntry = {
        path: p,
        type,
        mode: ino.mode & 0o7777,
        size: type === "dir" ? 0 : ino.size,
        read: type === "file" && ino.size <= limits.maxFileBytes ? lazy(() => readFile(f, ino), budget, ino.size) : () => null,
      };
      if (type === "symlink") {
        // The target is the inode's data; its isize is not always filled in.
        const target = ino.fragments.reduce<Fragment | undefined>((best, x) => (!best || x.version > best.version ? x : best), undefined);
        if (target) entry.target = f.buf.toString("utf8", target.at + INODE_SIZE, target.at + INODE_SIZE + target.csize);
      }
      result.entries.push(entry);
      if (type === "dir") walk(p, dirent.ino, depth + 1);
    }
  };
  try {
    walk("", ROOT_INO, 0);
    if (result.entries.length === 0) result.error = "empty filesystem";
  } catch (err) {
    result.error = errorMessage(err);
  }
  return result;
}
