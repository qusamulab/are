import { deflateRawSync, deflateSync } from "node:zlib";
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

// ── TLS records & handshakes ───────────────────────────────────────────────

/** A self-signed P-256 certificate with O=CN=mitmproxy (what an interception proxy presents). */
export const MITM_CERT_DER = Buffer.from(
  "MIICNTCCAdoCCQCfWTRD7tQjozAKBggqhkjOPQQDAjAoMRIwEAYDVQQKDAltaXRtcHJveHkxEjAQBgNVBAMMCW1pdG1wcm94eTAeFw0yNjEyMTMwNTEyMzhaFw0zNjEyMTAwNTEyMzhaMCgxEjAQBgNVBAoMCW1pdG1wcm94eTESMBAGA1UEAwwJbWl0bXByb3h5MIIBSzCCAQMGByqGSM49AgEwgfcCAQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAAAAAAAAAAAAAA////////////////MFsEIP////8AAAABAAAAAAAAAAAAAAAA///////////////8BCBaxjXYqjqT57PrvVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMVAMSdNgiG5wSTamZ44ROdJreBn36QBEEEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9QIhAP////8AAAAA//////////+85vqtpxeehPO5ysL8YyVRAgEBA0IABJIZ5a/L4/qk0tHcOgb+RZiQdAmgGkiaL7l9j5eMN49cWw5lUYnQJD3oPwTGDlyJ5ckc/6Eazcklc2EFLnY76YIwCgYIKoZIzj0EAwIDSQAwRgIhAPUFpD49aSFy6Jct02V8YhG2i8fj5C2KqncSnl901/TVAiEAw8F1JSAHFwrTqwfjQa7Qs4+IW+FLJEon6VT/d2QvjAo=",
  "base64",
);

export function tlsRecord(type: number, body: Buffer, version = 0x0303): Buffer {
  const h = Buffer.alloc(5);
  h[0] = type;
  h.writeUInt16BE(version, 1);
  h.writeUInt16BE(body.length, 3);
  return Buffer.concat([h, body]);
}

function hsMsg(type: number, body: Buffer): Buffer {
  const h = Buffer.alloc(4);
  h[0] = type;
  h.writeUIntBE(body.length, 1, 3);
  return Buffer.concat([h, body]);
}

function ext(type: number, data: Buffer): Buffer {
  const h = Buffer.alloc(4);
  h.writeUInt16BE(type, 0);
  h.writeUInt16BE(data.length, 2);
  return Buffer.concat([h, data]);
}

function withLen16(b: Buffer): Buffer {
  const h = Buffer.alloc(2);
  h.writeUInt16BE(b.length);
  return Buffer.concat([h, b]);
}

/** ClientHello handshake record with an SNI (and ALPN h2). */
export function clientHello(sni?: string): Buffer {
  const exts: Buffer[] = [];
  if (sni) {
    const name = Buffer.from(sni, "ascii");
    const entry = Buffer.concat([Buffer.from([0]), withLen16(name)]);
    exts.push(ext(0, withLen16(entry)));
  }
  const proto = Buffer.from("h2");
  exts.push(ext(16, withLen16(Buffer.concat([Buffer.from([proto.length]), proto]))));
  const body = Buffer.concat([
    Buffer.from([0x03, 0x03]),
    Buffer.alloc(32, 7),
    Buffer.from([0]), // session id
    Buffer.from([0x00, 0x02, 0x13, 0x01]), // cipher suites
    Buffer.from([0x01, 0x00]), // compression
    withLen16(Buffer.concat(exts)),
  ]);
  return tlsRecord(22, hsMsg(1, body), 0x0301);
}

/** ServerHello (TLS 1.3 via supported_versions, else 1.2), optionally followed by Certificate + ServerHelloDone (1.2). */
export function serverHello(opts: { tls13: boolean; cert?: Buffer }): Buffer {
  const exts = opts.tls13 ? withLen16(ext(43, Buffer.from([0x03, 0x04]))) : withLen16(Buffer.alloc(0));
  const body = Buffer.concat([Buffer.from([0x03, 0x03]), Buffer.alloc(32, 9), Buffer.from([0]), Buffer.from([0x13, 0x01]), Buffer.from([0]), exts]);
  const msgs = [hsMsg(2, body)];
  if (!opts.tls13 && opts.cert) {
    const one = Buffer.alloc(3);
    one.writeUIntBE(opts.cert.length, 0, 3);
    const list = Buffer.concat([one, opts.cert]);
    const total = Buffer.alloc(3);
    total.writeUIntBE(list.length, 0, 3);
    msgs.push(hsMsg(11, Buffer.concat([total, list])));
  }
  if (!opts.tls13) msgs.push(hsMsg(14, Buffer.alloc(0)));
  return tlsRecord(22, Buffer.concat(msgs));
}

export const appData = (n: number) => tlsRecord(23, Buffer.alloc(n, 0xab));
export const ccs = () => tlsRecord(20, Buffer.from([1]));
export const alert = (desc: number) => tlsRecord(21, Buffer.from([2, desc]));

// ── pcap / pcapng (Ethernet / IPv4 / TCP) ──────────────────────────────────

export interface PcapStep {
  from: "c" | "s";
  data?: Buffer;
  /** TCP flags; defaults to PSH|ACK for data. */
  flags?: number;
  /** Send this segment's bytes again (retransmission) right after. */
  retransmit?: boolean;
}

export interface PcapConn {
  client: [string, number];
  server: [string, number];
  /** Prepend a SYN / SYN-ACK handshake. Default true. */
  handshake?: boolean;
  steps: PcapStep[];
}

const SYN = 0x02, ACK = 0x10, PSH = 0x08;

function ipv4(a: string): Buffer {
  return Buffer.from(a.split(".").map(Number));
}

function frame(src: [string, number], dst: [string, number], seq: number, flags: number, payload: Buffer): Buffer {
  const tcp = Buffer.alloc(20);
  tcp.writeUInt16BE(src[1], 0);
  tcp.writeUInt16BE(dst[1], 2);
  tcp.writeUInt32BE(seq >>> 0, 4);
  tcp[12] = 5 << 4;
  tcp[13] = flags;
  tcp.writeUInt16BE(65535, 14);
  const ip = Buffer.alloc(20);
  ip[0] = 0x45;
  ip.writeUInt16BE(20 + 20 + payload.length, 2);
  ip[8] = 64;
  ip[9] = 6;
  ipv4(src[0]).copy(ip, 12);
  ipv4(dst[0]).copy(ip, 16);
  const eth = Buffer.alloc(14);
  eth.writeUInt16BE(0x0800, 12);
  return Buffer.concat([eth, ip, tcp, payload]);
}

/** Build the Ethernet frames of a set of TCP connections, in order. */
export function makeFrames(conns: PcapConn[]): Buffer[] {
  const out: Buffer[] = [];
  for (const c of conns) {
    let cs = 1000;
    let ss = 900000;
    if (c.handshake !== false) {
      out.push(frame(c.client, c.server, cs, SYN, Buffer.alloc(0)));
      out.push(frame(c.server, c.client, ss, SYN | ACK, Buffer.alloc(0)));
      cs++;
      ss++;
    }
    for (const st of c.steps) {
      const [src, dst] = st.from === "c" ? [c.client, c.server] : [c.server, c.client];
      const seq = st.from === "c" ? cs : ss;
      const data = st.data ?? Buffer.alloc(0);
      const flags = st.flags ?? (PSH | ACK);
      out.push(frame(src, dst, seq, flags, data));
      if (st.retransmit) out.push(frame(src, dst, seq, flags, data));
      const adv = data.length + (flags & 0x01 ? 1 : 0);
      if (st.from === "c") cs += adv;
      else ss += adv;
    }
  }
  return out;
}

/** Classic little-endian pcap (µs timestamps, Ethernet). */
export function makePcap(frames: Buffer[]): Buffer {
  const head = Buffer.alloc(24);
  head.writeUInt32LE(0xa1b2c3d4, 0);
  head.writeUInt16LE(2, 4);
  head.writeUInt16LE(4, 6);
  head.writeUInt32LE(65535, 16);
  head.writeUInt32LE(1, 20);
  const recs = frames.map((f, i) => {
    const h = Buffer.alloc(16);
    h.writeUInt32LE(1_700_000_000 + i, 0);
    h.writeUInt32LE(f.length, 8);
    h.writeUInt32LE(f.length, 12);
    return Buffer.concat([h, f]);
  });
  return Buffer.concat([head, ...recs]);
}

/** pcapng: SHB + one Ethernet IDB + an EPB per frame. */
export function makePcapng(frames: Buffer[]): Buffer {
  const block = (type: number, body: Buffer) => {
    const pad = (4 - (body.length % 4)) % 4;
    const len = 12 + body.length + pad;
    const b = Buffer.alloc(len);
    b.writeUInt32LE(type, 0);
    b.writeUInt32LE(len, 4);
    body.copy(b, 8);
    b.writeUInt32LE(len, len - 4);
    return b;
  };
  const shb = Buffer.alloc(16);
  shb.writeUInt32LE(0x1a2b3c4d, 0);
  shb.writeUInt16LE(1, 4);
  shb.writeBigInt64LE(-1n, 8);
  const idb = Buffer.alloc(8);
  idb.writeUInt16LE(1, 0);
  idb.writeUInt32LE(65535, 4);
  const epbs = frames.map((f, i) => {
    const h = Buffer.alloc(20);
    const ts = BigInt(1_700_000_000 + i) * 1_000_000n;
    h.writeUInt32LE(0, 0);
    h.writeUInt32LE(Number(ts >> 32n), 4);
    h.writeUInt32LE(Number(ts & 0xffffffffn), 8);
    h.writeUInt32LE(f.length, 12);
    h.writeUInt32LE(f.length, 16);
    return block(6, Buffer.concat([h, f]));
  });
  return Buffer.concat([block(0x0a0d0d0a, shb), block(1, idb), ...epbs]);
}

// ── Filesystem images (SquashFS 4.0 gzip, CramFS) ──────────────────────────

/** A file tree for filesystem builders: string/Buffer = file, object = directory, `{ link }` = symlink. */
export type FsTree = { [name: string]: string | Buffer | FsTree | { link: string } | { data: string | Buffer; mode: number } };

export type FsNode =
  | { kind: "dir"; mode: number; children: [string, FsNode][] }
  | { kind: "file"; mode: number; data: Buffer }
  | { kind: "link"; target: string };

export function toNode(v: FsTree[string]): FsNode {
  if (typeof v === "string" || Buffer.isBuffer(v)) return { kind: "file", mode: 0o644, data: Buffer.from(v) };
  if ("link" in v && typeof v.link === "string") return { kind: "link", target: v.link };
  if ("data" in v && "mode" in v && typeof v.mode === "number") return { kind: "file", mode: v.mode, data: Buffer.from(v.data as string | Buffer) };
  return { kind: "dir", mode: 0o755, children: Object.keys(v).sort().map((k) => [k, toNode((v as FsTree)[k])]) };
}

/** Uncompressed metadata stream (blocks of ≤ 8192 bytes) with SquashFS-style refs. */
class MetaWriter {
  private blocks: Buffer[] = [];
  private cur: number[] = [];
  /** Position (block start offset, offset within block) the next write lands at. */
  pos(): { block: number; off: number } {
    return { block: this.blocks.reduce((n, b) => n + b.length, 0), off: this.cur.length };
  }
  write(b: Buffer): void {
    for (const byte of b) {
      this.cur.push(byte);
      if (this.cur.length === 8192) this.flush();
    }
  }
  private flush(): void {
    const h = Buffer.alloc(2);
    h.writeUInt16LE(0x8000 | this.cur.length);
    this.blocks.push(Buffer.concat([h, Buffer.from(this.cur)]));
    this.cur = [];
  }
  finish(): Buffer {
    if (this.cur.length) this.flush();
    return Buffer.concat(this.blocks);
  }
}

/**
 * Minimal SquashFS 4.0 image: gzip data blocks (4 KiB), no fragments,
 * uncompressed metadata. Enough to exercise every code path the reader uses
 * for real images except fragments (covered by the mksquashfs conformance test).
 */
export function makeSquashfs(tree: FsTree): Buffer {
  const BS = 4096;
  const data: Buffer[] = [];
  let dataEnd = 96;
  const inodes = new MetaWriter();
  const dirs = new MetaWriter();
  let ino = 0;

  const header = (type: number, mode: number) => {
    const h = Buffer.alloc(16);
    h.writeUInt16LE(type, 0);
    h.writeUInt16LE(mode, 2);
    h.writeUInt32LE(++ino, 12);
    return h;
  };
  const emit = (node: FsNode, parentIno: number): { ref: bigint; type: number; ino: number } => {
    if (node.kind === "file") {
      const start = dataEnd;
      const sizes: number[] = [];
      for (let o = 0; o < node.data.length; o += BS) {
        const z = deflateSync(node.data.subarray(o, o + BS));
        data.push(z);
        dataEnd += z.length;
        sizes.push(z.length);
      }
      const p = inodes.pos();
      const h = header(2, node.mode);
      const b = Buffer.alloc(16 + sizes.length * 4);
      b.writeUInt32LE(start, 0);
      b.writeUInt32LE(0xffffffff, 4);
      b.writeUInt32LE(0, 8);
      b.writeUInt32LE(node.data.length, 12);
      sizes.forEach((s, i) => b.writeUInt32LE(s, 16 + i * 4));
      inodes.write(Buffer.concat([h, b]));
      return { ref: (BigInt(p.block) << 16n) | BigInt(p.off), type: 2, ino };
    }
    if (node.kind === "link") {
      const p = inodes.pos();
      const h = header(3, 0o777);
      const t = Buffer.from(node.target);
      const b = Buffer.alloc(8);
      b.writeUInt32LE(1, 0);
      b.writeUInt32LE(t.length, 4);
      inodes.write(Buffer.concat([h, b, t]));
      return { ref: (BigInt(p.block) << 16n) | BigInt(p.off), type: 3, ino };
    }
    const kids = node.children.map(([name, child]) => ({ name, ...emit(child, 0) }));
    const listing = dirs.pos();
    let size = 0;
    for (const k of kids) {
      const block = Number(k.ref >> 16n);
      const hdr = Buffer.alloc(12);
      hdr.writeUInt32LE(0, 0); // count - 1
      hdr.writeUInt32LE(block, 4);
      hdr.writeUInt32LE(k.ino, 8);
      const name = Buffer.from(k.name);
      const ent = Buffer.alloc(8);
      ent.writeUInt16LE(Number(k.ref & 0xffffn), 0);
      ent.writeInt16LE(0, 2);
      ent.writeUInt16LE(k.type, 4);
      ent.writeUInt16LE(name.length - 1, 6);
      dirs.write(Buffer.concat([hdr, ent, name]));
      size += 20 + name.length;
    }
    const p = inodes.pos();
    const h = header(1, node.mode);
    const b = Buffer.alloc(16);
    b.writeUInt32LE(listing.block, 0);
    b.writeUInt32LE(2 + kids.filter((k) => k.type === 1).length, 4);
    b.writeUInt16LE(size + 3, 8);
    b.writeUInt16LE(listing.off, 10);
    b.writeUInt32LE(parentIno, 12);
    inodes.write(Buffer.concat([h, b]));
    return { ref: (BigInt(p.block) << 16n) | BigInt(p.off), type: 1, ino };
  };

  const root = emit(toNode(tree), 0);
  const inodeTable = inodes.finish();
  const dirTable = dirs.finish();
  const inodeStart = dataEnd;
  const dirStart = inodeStart + inodeTable.length;
  const idMeta = Buffer.from([0x04, 0x80, 0, 0, 0, 0]); // one uncompressed block holding uid 0
  const idMetaStart = dirStart + dirTable.length;
  const idTableStart = idMetaStart + idMeta.length;
  const idTable = Buffer.alloc(8);
  idTable.writeBigUInt64LE(BigInt(idMetaStart));
  const total = idTableStart + 8;

  const sb = Buffer.alloc(96);
  sb.write("hsqs", 0, "latin1");
  sb.writeUInt32LE(ino, 4);
  sb.writeUInt32LE(BS, 12);
  sb.writeUInt32LE(0, 16); // fragments
  sb.writeUInt16LE(1, 20); // gzip
  sb.writeUInt16LE(12, 22); // log2(BS)
  sb.writeUInt16LE(0x0002 | 0x0010, 24); // uncompressed inodes... (flags are informational)
  sb.writeUInt16LE(1, 26);
  sb.writeUInt16LE(4, 28);
  sb.writeUInt16LE(0, 30);
  sb.writeBigUInt64LE(root.ref, 32);
  sb.writeBigUInt64LE(BigInt(total), 40);
  sb.writeBigUInt64LE(BigInt(idTableStart), 48);
  sb.writeBigUInt64LE(0xffffffffffffffffn, 56);
  sb.writeBigUInt64LE(BigInt(inodeStart), 64);
  sb.writeBigUInt64LE(BigInt(dirStart), 72);
  sb.writeBigUInt64LE(BigInt(idTableStart), 80);
  sb.writeBigUInt64LE(0xffffffffffffffffn, 88);
  return Buffer.concat([sb, ...data, inodeTable, dirTable, idMeta, idTable]);
}

/** Minimal little-endian CramFS image (zlib pages, standard block pointers). */
export function makeCramfs(tree: FsTree): Buffer {
  const PAGE = 4096;
  const chunks: Buffer[] = [];
  let len = 0;
  const alloc = (n: number) => {
    const at = len;
    const b = Buffer.alloc(n);
    chunks.push(b);
    len += n;
    return { at, b };
  };
  const pad4 = () => {
    if (len % 4) alloc(4 - (len % 4));
  };
  const inodeBytes = (mode: number, size: number, nameLen: number, offset: number) => {
    const b = Buffer.alloc(12);
    b.writeUInt16LE(mode, 0);
    b.writeUInt32LE(size & 0xffffff, 4);
    b.writeUInt32LE(((offset / 4) << 6) | (nameLen / 4), 8);
    return b;
  };
  const writeData = (data: Buffer): number => {
    pad4();
    const pages = Math.ceil(data.length / PAGE);
    const table = alloc(pages * 4);
    for (let i = 0; i < pages; i++) {
      alloc(0);
      const z = deflateSync(data.subarray(i * PAGE, (i + 1) * PAGE));
      const { b } = alloc(z.length);
      z.copy(b);
      table.b.writeUInt32LE(len, i * 4);
    }
    return table.at;
  };
  const MODE = { dir: 0o040000, file: 0o100000, link: 0o120000 };
  const writeDir = (node: Extract<FsNode, { kind: "dir" }>): { offset: number; size: number } => {
    if (node.children.length === 0) return { offset: 0, size: 0 }; // as mkcramfs writes empty dirs
    pad4();
    const names = node.children.map(([n]) => {
      const b = Buffer.from(n);
      return Buffer.concat([b, Buffer.alloc((4 - (b.length % 4)) % 4)]);
    });
    const size = names.reduce((s, n) => s + 12 + n.length, 0);
    const region = alloc(size);
    let p = 0;
    node.children.forEach(([, child], i) => {
      let ino: Buffer;
      if (child.kind === "dir") {
        const sub = writeDir(child);
        ino = inodeBytes(MODE.dir | child.mode, sub.size, names[i].length, sub.offset);
      } else if (child.kind === "file") {
        ino = inodeBytes(MODE.file | child.mode, child.data.length, names[i].length, child.data.length ? writeData(child.data) : 0);
      } else {
        const t = Buffer.from(child.target);
        ino = inodeBytes(MODE.link | 0o777, t.length, names[i].length, writeData(t));
      }
      ino.copy(region.b, p);
      names[i].copy(region.b, p + 12);
      p += 12 + names[i].length;
    });
    return { offset: region.at, size };
  };

  const sb = alloc(76);
  const root = toNode(tree) as Extract<FsNode, { kind: "dir" }>;
  const r = writeDir(root);
  inodeBytes(MODE.dir | 0o755, r.size, 0, r.offset).copy(sb.b, 64);
  sb.b.writeUInt32LE(0x28cd3d45, 0);
  sb.b.writeUInt32LE(len, 4);
  sb.b.writeUInt32LE(0x3, 8);
  sb.b.write("Compressed ROMFS", 16, "latin1");
  sb.b.write("Compressed", 48, "latin1");
  return Buffer.concat(chunks);
}

// ── Protobuf XML (app bundle manifests) ────────────────────────────────────

export interface ProtoXmlElement {
  tag: string;
  /** `raw` attributes carry only their text, as aapt2 writes for values it doesn't compile. */
  attrs?: Record<string, string | number | boolean | { raw: string } | { resourceId: number; value: boolean }>;
  children?: ProtoXmlElement[];
}

/** Encode an element tree as an `aapt.pb.XmlNode`, the way `aapt2 --proto-format` stores a manifest. */
export function makeProtoXml(root: ProtoXmlElement): Buffer {
  const varint = (n: number | bigint): Buffer => {
    const out: number[] = [];
    let v = BigInt.asUintN(64, BigInt(n));
    do {
      out.push(Number(v & 0x7fn) | (v > 0x7fn ? 0x80 : 0));
      v >>= 7n;
    } while (v);
    return Buffer.from(out);
  };
  const int = (field: number, n: number | bigint) => Buffer.concat([varint(field << 3), varint(n)]);
  const bytes = (field: number, b: Buffer | string) => Buffer.concat([varint((field << 3) | 2), varint(Buffer.byteLength(b)), Buffer.from(b as string)]);
  const attribute = (name: string, v: NonNullable<ProtoXmlElement["attrs"]>[string]): Buffer => {
    const value = typeof v === "object" ? ("raw" in v ? v.raw : v.value) : v;
    const parts = [bytes(1, "http://schemas.android.com/apk/res/android")];
    parts.push(typeof v === "object" && "resourceId" in v ? int(5, v.resourceId) : bytes(2, name));
    parts.push(bytes(3, String(value)));
    if (typeof value === "boolean") parts.push(bytes(6, bytes(7, int(8, value ? 1 : 0))));
    if (typeof value === "number") parts.push(bytes(6, bytes(7, int(6, value))));
    return Buffer.concat(parts);
  };
  const node = (e: ProtoXmlElement): Buffer =>
    bytes(
      1,
      Buffer.concat([
        bytes(3, e.tag),
        ...Object.entries(e.attrs ?? {}).map(([k, v]) => bytes(4, attribute(k, v))),
        ...(e.children ?? []).map((c) => bytes(5, node(c))),
      ]),
    );
  return node(root);
}
