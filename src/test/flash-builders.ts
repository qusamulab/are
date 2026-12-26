import { deflateRawSync, deflateSync } from "node:zlib";
import { crc32Le } from "../formats/crc32.js";
import { toNode, type FsNode, type FsTree } from "./builders.js";

/** Builders for flash filesystems (JFFS2, UBIFS) and the UBI layer under them. */

const S_IF = { dir: 0o040000, file: 0o100000, link: 0o120000 };
const PAGE = 4096;
const modeOf = (n: FsNode) => S_IF[n.kind] | (n.kind === "link" ? 0o777 : n.mode);
const contentOf = (n: FsNode) => (n.kind === "file" ? n.data : n.kind === "link" ? Buffer.from(n.target) : Buffer.alloc(0));
const pad = (b: Buffer, to: number, fill = 0) => Buffer.concat([b, Buffer.alloc((to - (b.length % to)) % to, fill)]);

/** Number every node depth-first from the root (inode 1) and visit it with its parent. */
function eachNode(tree: FsTree, visit: (node: FsNode, ino: number, parent: number, name: string) => void): void {
  let next = 1;
  const go = (node: FsNode, parent: number, name: string) => {
    const ino = next++;
    visit(node, ino, parent, name);
    if (node.kind === "dir") for (const [childName, child] of node.children) go(child, ino, childName);
  };
  go(toNode(tree), 0, "");
}

// ── JFFS2 ──────────────────────────────────────────────────────────────────

export interface Jffs2Node {
  type: "dirent" | "inode";
  ino: number;
  version: number;
  /** dirent */
  parent?: number;
  name?: string;
  /** inode */
  mode?: number;
  size?: number;
  offset?: number;
  data?: Buffer;
  /** Uncompressed length and codec, when `data` is already encoded. */
  dsize?: number;
  codec?: number;
  /** Superseded: the "accurate" bit is cleared on flash after the CRC was written. */
  obsolete?: boolean;
}

export function makeJffs2Nodes(nodes: Jffs2Node[], bigEndian = false): Buffer {
  const out: Buffer[] = [];
  for (const n of nodes) {
    const body = n.type === "dirent" ? Buffer.from(n.name!) : (n.data ?? Buffer.alloc(0));
    const head = n.type === "dirent" ? 40 : 68;
    const b = Buffer.concat([Buffer.alloc(head), body]);
    const u16 = (v: number, at: number) => (bigEndian ? b.writeUInt16BE(v, at) : b.writeUInt16LE(v, at));
    const u32 = (v: number, at: number) => (bigEndian ? b.writeUInt32BE(v, at) : b.writeUInt32LE(v, at));
    u16(0x1985, 0);
    u16(n.type === "dirent" ? 0xe001 : 0xe002, 2);
    u32(b.length, 4);
    u32(crc32Le(b, 0, 0, 8), 8);
    if (n.type === "dirent") {
      u32(n.parent!, 12);
      u32(n.version, 16);
      u32(n.ino, 20);
      b[28] = body.length;
      u32(crc32Le(b, 0, 0, 32), 32);
      u32(crc32Le(body, 0), 36);
    } else {
      u32(n.ino, 12);
      u32(n.version, 16);
      u32(n.mode!, 20);
      u32(n.size ?? 0, 28);
      u32(n.offset ?? 0, 44);
      u32(body.length, 48);
      u32(n.dsize ?? body.length, 52);
      b[56] = n.codec ?? 0;
      u32(crc32Le(body, 0), 60);
      u32(crc32Le(b, 0, 0, 60), 64);
    }
    if (n.obsolete) u16(n.type === "dirent" ? 0xc001 : 0xc002, 2);
    out.push(pad(b, 4, 0xff));
  }
  return Buffer.concat(out);
}

/** JFFS2 image with zlib-compressed pages, as `mkfs.jffs2` writes. */
export function makeJffs2(tree: FsTree, bigEndian = false): Buffer {
  const nodes: Jffs2Node[] = [];
  eachNode(tree, (node, ino, parent, name) => {
    if (parent) nodes.push({ type: "dirent", ino, parent, name, version: ino });
    const content = contentOf(node);
    const base = { type: "inode" as const, ino, mode: modeOf(node), size: content.length };
    if (node.kind !== "file" || content.length === 0) {
      nodes.push({ ...base, version: 1, data: content });
      return;
    }
    for (let at = 0, version = 1; at < content.length; at += PAGE, version++) {
      const page = content.subarray(at, at + PAGE);
      nodes.push({ ...base, version, offset: at, data: deflateSync(page), dsize: page.length, codec: 6 });
    }
  });
  return makeJffs2Nodes(nodes, bigEndian);
}

// ── UBIFS ──────────────────────────────────────────────────────────────────

export const UBIFS_LEB = 16384;

/** UBIFS image (raw-deflate data blocks), laid out like `mkfs.ubifs` output: superblock, two masters, nodes, index. */
export function makeUbifs(tree: FsTree, opts: { dirty?: boolean } = {}): Buffer {
  const lebs: Buffer[] = [Buffer.alloc(0), Buffer.alloc(0), Buffer.alloc(0)];
  const node = (type: number, length: number, fill: (b: Buffer) => void): Buffer => {
    const b = Buffer.alloc(length);
    b.writeUInt32LE(0x06101831, 0);
    b.writeUInt32LE(length, 16);
    b[20] = type;
    fill(b);
    b.writeUInt32LE(crc32Le(b, 0xffffffff, 8), 4);
    return b;
  };
  interface Branch {
    lnum: number;
    offs: number;
    len: number;
    key: [number, number];
  }
  const place = (b: Buffer, key: [number, number]): Branch => {
    if (lebs.length === 3 || lebs[lebs.length - 1].length + b.length > UBIFS_LEB) lebs.push(Buffer.alloc(0));
    const lnum = lebs.length - 1;
    const offs = lebs[lnum].length;
    lebs[lnum] = pad(Buffer.concat([lebs[lnum], b]), 8);
    return { lnum, offs, len: b.length, key };
  };

  let level: Branch[] = [];
  eachNode(tree, (n, ino, parent, name) => {
    const content = contentOf(n);
    const inline = n.kind === "link" ? content : Buffer.alloc(0);
    level.push(
      place(
        node(0, 160 + inline.length, (b) => {
          b.writeUInt32LE(ino, 24);
          b.writeBigUInt64LE(BigInt(content.length), 48);
          b.writeUInt32LE(modeOf(n), 104);
          b.writeUInt32LE(inline.length, 112);
          inline.copy(b, 160);
        }),
        [ino, 0],
      ),
    );
    if (parent) {
      const raw = Buffer.from(name);
      level.push(
        place(
          node(2, 56 + raw.length + 1, (b) => {
            b.writeBigUInt64LE(BigInt(ino), 40);
            b.writeUInt16LE(raw.length, 50);
            raw.copy(b, 56);
          }),
          [parent, ((2 << 29) | ino) >>> 0],
        ),
      );
    }
    if (n.kind !== "file") return;
    for (let block = 0; block * PAGE < content.length; block++) {
      const page = content.subarray(block * PAGE, (block + 1) * PAGE);
      const z = deflateRawSync(page);
      const b = node(1, 48 + z.length, (d) => {
        d.writeUInt32LE(page.length, 40);
        d.writeUInt16LE(2, 44);
        z.copy(d, 48);
      });
      level.push(place(b, [ino, ((1 << 29) | block) >>> 0]));
    }
  });
  for (let depth = 0; depth === 0 || level.length > 1; depth++) {
    const parents: Branch[] = [];
    for (let i = 0; i < level.length; i += 8) {
      const children = level.slice(i, i + 8);
      const b = node(9, 28 + children.length * 20, (d) => {
        d.writeUInt16LE(children.length, 24);
        d.writeUInt16LE(depth, 26);
        children.forEach((c, j) => [c.lnum, c.offs, c.len, ...c.key].forEach((v, k) => d.writeUInt32LE(v, 28 + j * 20 + k * 4)));
      });
      parents.push(place(b, children[0].key));
    }
    level = parents;
  }

  lebs[0] = node(6, 4096, (b) => {
    b.writeUInt32LE(UBIFS_LEB, 36);
    b.writeUInt32LE(lebs.length, 40);
    b.writeUInt16LE(2, 84);
  });
  const master = (commit: number, root: Branch) =>
    node(7, 512, (b) => {
      b.writeBigUInt64LE(BigInt(commit), 32);
      b.writeUInt32LE(opts.dirty ? 1 : 2, 40);
      b.writeUInt32LE(root.lnum, 48);
      b.writeUInt32LE(root.offs, 52);
      b.writeUInt32LE(root.len, 56);
    });
  // An older commit that points nowhere useful precedes the current one.
  lebs[1] = lebs[2] = Buffer.concat([master(1, { ...level[0], lnum: 0, offs: 0 }), master(2, level[0])]);
  return Buffer.concat(lebs.map((l) => pad(l, UBIFS_LEB, 0xff)));
}

// ── UBI ────────────────────────────────────────────────────────────────────

const VID_OFFSET = 512;
const DATA_OFFSET = 1024;
export const UBI_PEB = UBIFS_LEB + DATA_OFFSET;

/** UBI image holding the given volumes, its erase blocks in reverse order plus a stale copy of the first one. */
export function makeUbi(volumes: { name: string; data: Buffer; static?: boolean }[]): Buffer {
  const crcAt = (b: Buffer, start: number, at: number) => b.writeUInt32BE(crc32Le(b, 0xffffffff, start, at), at);
  const peb = (id: number, lnum: number, sequence: number, data: Buffer, isStatic = false): Buffer => {
    const b = Buffer.alloc(UBI_PEB, 0xff);
    b.fill(0, 0, 64).write("UBI#", 0, "latin1");
    b.writeUInt32BE(VID_OFFSET, 16);
    b.writeUInt32BE(DATA_OFFSET, 20);
    crcAt(b, 0, 60);
    b.fill(0, VID_OFFSET, VID_OFFSET + 64).write("UBI!", VID_OFFSET, "latin1");
    b[VID_OFFSET + 5] = isStatic ? 2 : 1;
    b.writeUInt32BE(id, VID_OFFSET + 8);
    b.writeUInt32BE(lnum, VID_OFFSET + 12);
    b.writeUInt32BE(isStatic ? data.length : 0, VID_OFFSET + 20);
    b.writeBigUInt64BE(BigInt(sequence), VID_OFFSET + 40);
    crcAt(b, VID_OFFSET, VID_OFFSET + 60);
    data.copy(b, DATA_OFFSET);
    return b;
  };
  const table = Buffer.alloc(128 * 172 > UBIFS_LEB ? 64 * 172 : 128 * 172);
  for (let id = 0; id * 172 < table.length; id++) {
    const record = table.subarray(id * 172, (id + 1) * 172);
    if (volumes[id]) {
      record.writeUInt16BE(volumes[id].name.length, 14);
      record.write(volumes[id].name, 16);
    }
    crcAt(record, 0, 168);
  }
  const pebs = [peb(0x7fffefff, 0, 1, table)];
  let sequence = 10;
  volumes.forEach((v, id) => {
    for (let lnum = 0; lnum * UBIFS_LEB < v.data.length; lnum++) {
      pebs.push(peb(id, lnum, sequence++, v.data.subarray(lnum * UBIFS_LEB, (lnum + 1) * UBIFS_LEB), v.static));
    }
  });
  return Buffer.concat([...pebs.reverse(), peb(0, 0, 2, Buffer.from("stale copy left by an interrupted update"))]);
}
