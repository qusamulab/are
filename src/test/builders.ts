import { deflateRawSync } from "node:zlib";
/**
 * Byte-level fixture builders for tests. Each produces the smallest valid
 * structure the corresponding ARE parser needs, so tests exercise real parsing
 * without checking binary fixtures into the repo. Excluded from the build.
 */

// ── ZIP (stored) with optional APK Signing Block ───────────────────────────

export function makeZip(
  entries: { name: string; data: Buffer; deflate?: boolean; declaredSize?: number }[],
  opts: { signingBlockIds?: number[] } = {},
): Buffer {
  const chunks: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const e of entries) {
    const name = Buffer.from(e.name, "utf8");
    const body = e.deflate ? deflateRawSync(e.data) : e.data;
    const method = e.deflate ? 8 : 0;
    const usize = e.declaredSize ?? e.data.length;
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(body.length, 18);
    lh.writeUInt32LE(usize, 22);
    lh.writeUInt16LE(name.length, 26);
    const localOffset = offset;
    chunks.push(lh, name, body);
    offset += lh.length + name.length + body.length;

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(method, 10);
    cd.writeUInt32LE(body.length, 20);
    cd.writeUInt32LE(usize, 24);
    cd.writeUInt16LE(name.length, 28);
    cd.writeUInt32LE(localOffset, 42);
    central.push(cd, name);
  }

  if (opts.signingBlockIds?.length) {
    // uint64 size | (uint64 len | uint32 id | value)… | uint64 size | magic
    const pairs = opts.signingBlockIds.map((id) => {
      const value = Buffer.alloc(4);
      const pair = Buffer.alloc(8 + 4 + value.length);
      pair.writeBigUInt64LE(BigInt(4 + value.length), 0);
      pair.writeUInt32LE(id >>> 0, 8);
      value.copy(pair, 12);
      return pair;
    });
    const pairsBuf = Buffer.concat(pairs);
    const size = BigInt(pairsBuf.length + 8 + 16);
    const head = Buffer.alloc(8);
    head.writeBigUInt64LE(size);
    const tail = Buffer.alloc(8);
    tail.writeBigUInt64LE(size);
    const block = Buffer.concat([head, pairsBuf, tail, Buffer.from("APK Sig Block 42", "latin1")]);
    chunks.push(block);
    offset += block.length;
  }

  const cdBuf = Buffer.concat(central);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...chunks, cdBuf, eocd]);
}

// ── Android binary XML ─────────────────────────────────────────────────────

export interface AxmlNode {
  tag: string;
  attrs?: Record<string, string | boolean>;
  children?: AxmlNode[];
}

export function makeAxml(root: AxmlNode): Buffer {
  const strings: string[] = [];
  const idx = (s: string) => {
    let i = strings.indexOf(s);
    if (i === -1) {
      strings.push(s);
      i = strings.length - 1;
    }
    return i;
  };
  // Pre-intern so the pool is complete before serialising elements.
  const walk = (n: AxmlNode) => {
    idx(n.tag);
    for (const [k, v] of Object.entries(n.attrs ?? {})) {
      idx(k);
      if (typeof v === "string") idx(v);
    }
    n.children?.forEach(walk);
  };
  walk(root);

  const chunks: Buffer[] = [];
  const emit = (n: AxmlNode) => {
    const attrs = Object.entries(n.attrs ?? {});
    const start = Buffer.alloc(16 + 20 + attrs.length * 20);
    start.writeUInt16LE(0x0102, 0);
    start.writeUInt16LE(16, 2);
    start.writeUInt32LE(start.length, 4);
    start.writeUInt32LE(0xffffffff, 12);
    start.writeUInt32LE(0xffffffff, 16); // ns
    start.writeUInt32LE(idx(n.tag), 20);
    start.writeUInt16LE(20, 24); // attributeStart
    start.writeUInt16LE(20, 26); // attributeSize
    start.writeUInt16LE(attrs.length, 28);
    attrs.forEach(([k, v], i) => {
      const a = 36 + i * 20;
      start.writeUInt32LE(0xffffffff, a);
      start.writeUInt32LE(idx(k), a + 4);
      start.writeUInt16LE(8, a + 12);
      if (typeof v === "boolean") {
        start.writeInt32LE(-1, a + 8);
        start[a + 15] = 0x12;
        start.writeUInt32LE(v ? 0xffffffff : 0, a + 16);
      } else {
        start.writeInt32LE(idx(v), a + 8);
        start[a + 15] = 0x03;
        start.writeUInt32LE(idx(v), a + 16);
      }
    });
    chunks.push(start);
    n.children?.forEach(emit);
    const end = Buffer.alloc(24);
    end.writeUInt16LE(0x0103, 0);
    end.writeUInt16LE(16, 2);
    end.writeUInt32LE(24, 4);
    end.writeUInt32LE(0xffffffff, 16);
    end.writeUInt32LE(idx(n.tag), 20);
    chunks.push(end);
  };
  emit(root);

  // UTF-16 string pool.
  const data = Buffer.concat(
    strings.map((s) => {
      const b = Buffer.alloc(2 + s.length * 2 + 2);
      b.writeUInt16LE(s.length, 0);
      b.write(s, 2, "utf16le");
      return b;
    }),
  );
  const pad = (4 - (data.length % 4)) % 4;
  const offsets = Buffer.alloc(strings.length * 4);
  let o = 0;
  strings.forEach((s, i) => {
    offsets.writeUInt32LE(o, i * 4);
    o += 2 + s.length * 2 + 2;
  });
  const poolHeader = Buffer.alloc(28);
  const poolSize = 28 + offsets.length + data.length + pad;
  poolHeader.writeUInt16LE(0x0001, 0);
  poolHeader.writeUInt16LE(28, 2);
  poolHeader.writeUInt32LE(poolSize, 4);
  poolHeader.writeUInt32LE(strings.length, 8);
  poolHeader.writeUInt32LE(28 + offsets.length, 20);
  const pool = Buffer.concat([poolHeader, offsets, data, Buffer.alloc(pad)]);

  const body = Buffer.concat([pool, ...chunks]);
  const header = Buffer.alloc(8);
  header.writeUInt16LE(0x0003, 0);
  header.writeUInt16LE(8, 2);
  header.writeUInt32LE(8 + body.length, 4);
  return Buffer.concat([header, body]);
}

// ── DEX ────────────────────────────────────────────────────────────────────

export function makeDex(descriptors: string[]): Buffer {
  const n = descriptors.length;
  const stringIdsOff = 0x70;
  const typeIdsOff = stringIdsOff + 4 * n;
  const classDefsOff = typeIdsOff + 4 * n;
  const dataOff = classDefsOff + 32 * n;
  const strData = descriptors.map((d) => Buffer.concat([Buffer.from([d.length]), Buffer.from(d, "latin1"), Buffer.from([0])]));
  const total = dataOff + strData.reduce((a, b) => a + b.length, 0);
  const buf = Buffer.alloc(total);
  buf.write("dex\n035\0", 0, "latin1");
  buf.writeUInt32LE(n, 56);
  buf.writeUInt32LE(stringIdsOff, 60);
  buf.writeUInt32LE(n, 64);
  buf.writeUInt32LE(typeIdsOff, 68);
  buf.writeUInt32LE(n, 96);
  buf.writeUInt32LE(classDefsOff, 100);
  let p = dataOff;
  strData.forEach((s, i) => {
    buf.writeUInt32LE(p, stringIdsOff + i * 4);
    buf.writeUInt32LE(i, typeIdsOff + i * 4);
    buf.writeUInt32LE(i, classDefsOff + i * 32);
    s.copy(buf, p);
    p += s.length;
  });
  return buf;
}

// ── ELF64 ──────────────────────────────────────────────────────────────────

export function makeElf(opts: { pie: boolean; nx: boolean; relro: boolean; canary: boolean }): Buffer {
  const phnum = 1 + (opts.relro ? 1 : 0);
  const buf = Buffer.alloc(64 + phnum * 56 + 64);
  buf.write("\x7fELF", 0, "latin1");
  buf[4] = 2; // 64-bit
  buf[5] = 1; // little-endian
  buf.writeUInt16LE(opts.pie ? 3 : 2, 16);
  buf.writeUInt16LE(183, 18); // aarch64
  buf.writeBigUInt64LE(64n, 32); // phoff
  buf.writeUInt16LE(56, 54);
  buf.writeUInt16LE(phnum, 56);
  let ph = 64;
  buf.writeUInt32LE(0x6474e551, ph); // PT_GNU_STACK
  buf.writeUInt32LE(opts.nx ? 6 : 7, ph + 4);
  ph += 56;
  if (opts.relro) buf.writeUInt32LE(0x6474e552, ph);
  if (opts.canary) buf.write("__stack_chk_fail", 64 + phnum * 56, "latin1");
  return buf;
}

// ── Mach-O 64 ──────────────────────────────────────────────────────────────

export function makeMacho(opts: { pie: boolean; nlocalsym: number; entitlements?: string }): Buffer {
  const dysymtab = Buffer.alloc(80);
  dysymtab.writeUInt32LE(0xb, 0);
  dysymtab.writeUInt32LE(80, 4);
  dysymtab.writeUInt32LE(opts.nlocalsym, 12);
  const cmds: Buffer[] = [dysymtab];
  let sigBlob: Buffer | null = null;
  if (opts.entitlements) {
    const xml = Buffer.from(opts.entitlements, "utf8");
    const ent = Buffer.alloc(8 + xml.length);
    ent.writeUInt32BE(0xfade7171, 0);
    ent.writeUInt32BE(8 + xml.length, 4);
    xml.copy(ent, 8);
    const sb = Buffer.alloc(12 + 8);
    sb.writeUInt32BE(0xfade0cc0, 0);
    sb.writeUInt32BE(sb.length + ent.length, 4);
    sb.writeUInt32BE(1, 8);
    sb.writeUInt32BE(5, 12); // CSSLOT_ENTITLEMENTS
    sb.writeUInt32BE(sb.length, 16);
    sigBlob = Buffer.concat([sb, ent]);
    cmds.push(Buffer.alloc(16));
  }
  const sizeofcmds = cmds.reduce((a, b) => a + b.length, 0);
  const header = Buffer.alloc(32);
  header.writeUInt32LE(0xfeedfacf, 0);
  header.writeUInt32LE(0x0100000c, 4);
  header.writeUInt32LE(2, 12); // MH_EXECUTE
  header.writeUInt32LE(cmds.length, 16);
  header.writeUInt32LE(sizeofcmds, 20);
  header.writeUInt32LE(opts.pie ? 0x200000 : 0, 24);
  const sigOff = 32 + sizeofcmds;
  if (sigBlob) {
    const cs = cmds[1];
    cs.writeUInt32LE(0x1d, 0);
    cs.writeUInt32LE(16, 4);
    cs.writeUInt32LE(sigOff, 8);
    cs.writeUInt32LE(sigBlob.length, 12);
  }
  const pad = Buffer.alloc(64);
  return Buffer.concat([header, ...cmds, sigBlob ?? Buffer.alloc(0), pad]);
}

// ── PE32+ ──────────────────────────────────────────────────────────────────

export function makePe(opts: { aslr: boolean; nx: boolean; cfg: boolean; dotnet: boolean; pdb?: string }): Buffer {
  const lfanew = 0x80;
  const opt = lfanew + 24;
  const buf = Buffer.alloc(opt + 240 + 256);
  buf.write("MZ", 0, "latin1");
  buf.writeUInt32LE(lfanew, 0x3c);
  buf.writeUInt32LE(0x00004550, lfanew);
  buf.writeUInt16LE(0x8664, lfanew + 4);
  buf.writeUInt16LE(240, lfanew + 20);
  buf.writeUInt16LE(0x20b, opt);
  let dll = 0;
  if (opts.aslr) dll |= 0x40;
  if (opts.nx) dll |= 0x100;
  if (opts.cfg) dll |= 0x4000;
  buf.writeUInt16LE(dll, opt + 70);
  buf.writeUInt32LE(16, opt + 108);
  if (opts.dotnet) buf.writeUInt32LE(0x2008, opt + 112 + 14 * 8);
  if (opts.pdb) buf.write(opts.pdb, opt + 240, "latin1");
  return buf;
}

// ── WebAssembly ────────────────────────────────────────────────────────────

function uleb(n: number): Buffer {
  const out: number[] = [];
  do {
    let b = n & 0x7f;
    n = Math.floor(n / 128);
    if (n > 0) b |= 0x80;
    out.push(b);
  } while (n > 0);
  return Buffer.from(out);
}

/** A minimal valid wasm module with the given custom sections (names only). */
export function makeWasm(customSections: string[]): Buffer {
  const parts: Buffer[] = [Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])];
  // one empty type section so there's a non-custom section too
  parts.push(Buffer.from([0x01, 0x01, 0x00]));
  for (const name of customSections) {
    const nameBuf = Buffer.from(name, "utf8");
    const body = Buffer.concat([uleb(nameBuf.length), nameBuf, Buffer.from("payload")]);
    parts.push(Buffer.from([0x00]), uleb(body.length), body);
  }
  return Buffer.concat(parts);
}

// ── Electron asar ──────────────────────────────────────────────────────────

/** Build an asar archive from { path: content }. */
export function makeAsar(files: Record<string, string>): Buffer {
  type Node = { files?: Record<string, Node>; size?: number; offset?: string };
  const root: Node = { files: {} };
  const blobs: Buffer[] = [];
  let offset = 0;
  for (const [p, content] of Object.entries(files)) {
    const data = Buffer.from(content, "utf8");
    const segs = p.split("/");
    let node = root;
    for (const seg of segs.slice(0, -1)) {
      node.files![seg] ??= { files: {} };
      node = node.files![seg];
    }
    node.files![segs[segs.length - 1]] = { size: data.length, offset: String(offset) };
    blobs.push(data);
    offset += data.length;
  }
  const json = Buffer.from(JSON.stringify(root), "utf8");
  const pad = (4 - (json.length % 4)) % 4;
  const headerSize = 8 + json.length + pad;
  const head = Buffer.alloc(16);
  head.writeUInt32LE(4, 0);
  head.writeUInt32LE(headerSize, 4);
  head.writeUInt32LE(headerSize - 4, 8);
  head.writeUInt32LE(json.length, 12);
  return Buffer.concat([head, json, Buffer.alloc(pad), ...blobs]);
}
