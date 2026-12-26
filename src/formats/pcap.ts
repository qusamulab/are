import { UserError } from "../core/errors.js";

/**
 * Packet captures: pcap / pcapng → IPv4/IPv6 → TCP streams.
 *
 * Just enough of each layer to rebuild the byte streams of TCP connections
 * from a capture recorded through an intercepting proxy, so TLS handshakes can
 * be inspected. Dependency-free and bounded; anything malformed is skipped,
 * never thrown.
 */

export interface Packet {
  /** Seconds since the epoch (fractional). */
  ts: number;
  linkType: number;
  data: Buffer;
}

export class CaptureError extends UserError {}

const MAX_PACKETS = 2_000_000;
const MAX_STREAM_BYTES = 16 * 1024 * 1024;

// Link-layer types we decode (https://www.tcpdump.org/linktypes.html).
const LINK_NULL = 0;
const LINK_ETHERNET = 1;
const LINK_RAW = 101;
const LINK_LOOP = 108;
const LINK_LINUX_SLL = 113;
const LINK_IPV4 = 228;
const LINK_IPV6 = 229;
const LINK_LINUX_SLL2 = 276;

/** Parse a classic pcap or pcapng file into packets. */
export function readCapture(buf: Buffer): Packet[] {
  if (buf.length < 4) throw new CaptureError("file is too short to be a capture");
  const magic = buf.readUInt32BE(0);
  if (magic === 0x0a0d0d0a) return readPcapng(buf);
  if (magic === 0xa1b2c3d4 || magic === 0xa1b23c4d) return readPcap(buf, false, magic === 0xa1b23c4d);
  if (magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1) return readPcap(buf, true, magic === 0x4d3cb2a1);
  throw new CaptureError("not a pcap/pcapng capture");
}

function readPcap(buf: Buffer, le: boolean, nanos: boolean): Packet[] {
  if (buf.length < 24) throw new CaptureError("truncated pcap header");
  const u32 = (o: number) => (le ? buf.readUInt32LE(o) : buf.readUInt32BE(o));
  const linkType = u32(20) & 0x0fffffff;
  const out: Packet[] = [];
  let p = 24;
  while (p + 16 <= buf.length && out.length < MAX_PACKETS) {
    const sec = u32(p);
    const frac = u32(p + 4);
    const incl = u32(p + 8);
    p += 16;
    if (p + incl > buf.length) break;
    out.push({ ts: sec + frac / (nanos ? 1e9 : 1e6), linkType, data: buf.subarray(p, p + incl) });
    p += incl;
  }
  return out;
}

function readPcapng(buf: Buffer): Packet[] {
  const out: Packet[] = [];
  let le = true;
  // Per-section interface table: link type and timestamp resolution.
  let ifaces: { linkType: number; tsDiv: number }[] = [];
  let p = 0;
  while (p + 12 <= buf.length && out.length < MAX_PACKETS) {
    const typeRaw = buf.readUInt32LE(p);
    if (typeRaw === 0x0a0d0d0a) {
      // Section Header Block: byte-order magic decides endianness for the section.
      le = buf.readUInt32LE(p + 8) === 0x1a2b3c4d;
      ifaces = [];
    }
    const u32 = (o: number) => (le ? buf.readUInt32LE(o) : buf.readUInt32BE(o));
    const u16 = (o: number) => (le ? buf.readUInt16LE(o) : buf.readUInt16BE(o));
    const type = u32(p);
    const len = u32(p + 4);
    if (len < 12 || p + len > buf.length) break;
    const body = p + 8;
    if (type === 0x00000001) {
      // Interface Description Block; look for if_tsresol (option 9).
      let tsDiv = 1e6;
      let o = body + 8;
      while (o + 4 <= p + len - 4) {
        const code = u16(o);
        const olen = u16(o + 2);
        if (code === 0) break;
        if (code === 9 && olen >= 1) {
          const r = buf[o + 4];
          tsDiv = r & 0x80 ? 2 ** (r & 0x7f) : 10 ** r;
        }
        o += 4 + ((olen + 3) & ~3);
      }
      ifaces.push({ linkType: u16(body), tsDiv });
    } else if (type === 0x00000006) {
      // Enhanced Packet Block.
      const iface = ifaces[u32(body)];
      const ts = u32(body + 4) * 2 ** 32 + u32(body + 8);
      const caplen = u32(body + 12);
      const data = body + 20;
      if (iface && data + caplen <= p + len) {
        out.push({ ts: ts / iface.tsDiv, linkType: iface.linkType, data: buf.subarray(data, data + caplen) });
      }
    } else if (type === 0x00000003) {
      // Simple Packet Block (no timestamp; interface 0).
      const iface = ifaces[0];
      const orig = u32(body);
      const caplen = Math.min(orig, len - 16);
      if (iface) out.push({ ts: 0, linkType: iface.linkType, data: buf.subarray(body + 4, body + 4 + caplen) });
    }
    p += len;
  }
  return out;
}

export interface TcpSegment {
  ts: number;
  src: string;
  dst: string;
  sport: number;
  dport: number;
  seq: number;
  flags: number;
  payload: Buffer;
}

export const TCP_FIN = 0x01;
export const TCP_SYN = 0x02;
export const TCP_RST = 0x04;
export const TCP_ACK = 0x10;

/** Strip the link layer; returns the IP packet or null. */
function ipPayload(pkt: Packet): Buffer | null {
  const d = pkt.data;
  switch (pkt.linkType) {
    case LINK_ETHERNET: {
      let off = 12;
      let ethType = d.length >= 14 ? d.readUInt16BE(12) : 0;
      // 802.1Q / QinQ VLAN tags.
      while ((ethType === 0x8100 || ethType === 0x88a8) && d.length >= off + 6) {
        off += 4;
        ethType = d.readUInt16BE(off);
      }
      return ethType === 0x0800 || ethType === 0x86dd ? d.subarray(off + 2) : null;
    }
    case LINK_NULL:
    case LINK_LOOP:
      return d.length > 4 ? d.subarray(4) : null;
    case LINK_RAW:
    case LINK_IPV4:
    case LINK_IPV6:
      return d;
    case LINK_LINUX_SLL:
      return d.length > 16 ? d.subarray(16) : null;
    case LINK_LINUX_SLL2:
      return d.length > 20 ? d.subarray(20) : null;
    default:
      return null;
  }
}

function ipv6String(b: Buffer): string {
  const parts: string[] = [];
  for (let i = 0; i < 16; i += 2) parts.push(b.readUInt16BE(i).toString(16));
  return parts.join(":").replace(/(^|:)0(:0)+(:|$)/, "::");
}

/** Decode a TCP segment from a captured packet; null for anything else. */
export function decodeTcp(pkt: Packet): TcpSegment | null {
  const ip = ipPayload(pkt);
  if (!ip || ip.length < 20) return null;
  const version = ip[0] >> 4;
  let src: string;
  let dst: string;
  let l4: Buffer;
  if (version === 4) {
    const ihl = (ip[0] & 0x0f) * 4;
    if (ip[9] !== 6 || ip.length < ihl + 20) return null;
    // Later IP fragments carry no TCP header.
    if ((ip.readUInt16BE(6) & 0x1fff) !== 0) return null;
    const total = Math.min(ip.readUInt16BE(2) || ip.length, ip.length);
    src = `${ip[12]}.${ip[13]}.${ip[14]}.${ip[15]}`;
    dst = `${ip[16]}.${ip[17]}.${ip[18]}.${ip[19]}`;
    l4 = ip.subarray(ihl, total);
  } else if (version === 6) {
    if (ip.length < 60 || ip[6] !== 6) return null; // extension headers are not followed
    const plen = ip.readUInt16BE(4);
    src = ipv6String(ip.subarray(8, 24));
    dst = ipv6String(ip.subarray(24, 40));
    l4 = ip.subarray(40, Math.min(40 + plen, ip.length));
  } else {
    return null;
  }
  if (l4.length < 20) return null;
  const dataOff = (l4[12] >> 4) * 4;
  if (dataOff < 20 || dataOff > l4.length) return null;
  return {
    ts: pkt.ts,
    src,
    dst,
    sport: l4.readUInt16BE(0),
    dport: l4.readUInt16BE(2),
    seq: l4.readUInt32BE(4),
    flags: l4[13],
    payload: l4.subarray(dataOff),
  };
}

export interface Endpoint {
  host: string;
  port: number;
}

/** One reassembled TCP connection. */
export interface TcpStream {
  client: Endpoint;
  server: Endpoint;
  /** Bytes the client sent, in order (up to the first gap). */
  toServer: Buffer;
  /** Bytes the server sent, in order (up to the first gap). */
  toClient: Buffer;
  /** True when a hole in the sequence space cut a direction short. */
  gap: boolean;
  /** Who closed the connection, if a FIN/RST was seen. */
  closedBy?: "client" | "server";
  reset: boolean;
  start: number;
}

interface Half {
  isn?: number;
  segs: { seq: number; payload: Buffer }[];
  fin: boolean;
  rst: boolean;
  /** Timestamp of the first FIN/RST from this side. */
  closeTs?: number;
}

interface Flow {
  a: Endpoint;
  b: Endpoint;
  ab: Half;
  ba: Half;
  /** Who sent the bare SYN, when seen. */
  synFrom?: "a" | "b";
  start: number;
}

const key = (e: Endpoint) => `${e.host}|${e.port}`;

function assemble(h: Half): { data: Buffer; gap: boolean } {
  if (h.segs.length === 0) return { data: Buffer.alloc(0), gap: false };
  // Relative sequence numbers (mod 2^32) so wraparound and unknown ISNs both work.
  const base = h.isn ?? h.segs.reduce((m, s) => (((s.seq - m) | 0) < 0 ? s.seq : m), h.segs[0].seq);
  const segs = h.segs.map((s) => ({ rel: (s.seq - base) >>> 0, payload: s.payload })).sort((x, y) => x.rel - y.rel);
  const parts: Buffer[] = [];
  let next = 0;
  let gap = false;
  for (const s of segs) {
    const end = s.rel + s.payload.length;
    if (end <= next) continue; // retransmission
    if (s.rel > next) {
      gap = true;
      break;
    }
    parts.push(s.payload.subarray(next - s.rel));
    next = end;
    if (next > MAX_STREAM_BYTES) break;
  }
  return { data: Buffer.concat(parts), gap };
}

const looksLikeClientHello = (b: Buffer) => b.length >= 6 && b[0] === 0x16 && b[1] === 0x03 && b[5] === 0x01;

/** Group segments into connections and rebuild each direction's byte stream. */
export function tcpStreams(packets: Packet[]): TcpStream[] {
  const flows = new Map<string, Flow>();
  for (const pkt of packets) {
    const seg = decodeTcp(pkt);
    if (!seg) continue;
    const s: Endpoint = { host: seg.src, port: seg.sport };
    const d: Endpoint = { host: seg.dst, port: seg.dport };
    const fwdKey = `${key(s)}>${key(d)}`;
    const revKey = `${key(d)}>${key(s)}`;
    let flow = flows.get(fwdKey);
    let dir: "a" | "b" = "a";
    if (!flow) {
      flow = flows.get(revKey);
      dir = "b";
    }
    // A new SYN on a closed 4-tuple starts a new connection (port reuse).
    if (flow && seg.flags & TCP_SYN && !(seg.flags & TCP_ACK) && (flow.ab.fin || flow.ab.rst || flow.ba.fin || flow.ba.rst)) {
      flows.delete(dir === "a" ? fwdKey : revKey);
      flows.set(`${fwdKey}#${pkt.ts}`, flow);
      flow = undefined;
    }
    if (!flow) {
      flow = { a: s, b: d, ab: { segs: [], fin: false, rst: false }, ba: { segs: [], fin: false, rst: false }, start: seg.ts };
      flows.set(fwdKey, flow);
      dir = "a";
    }
    const half = dir === "a" ? flow.ab : flow.ba;
    if (seg.flags & TCP_SYN) {
      half.isn = (seg.seq + 1) >>> 0;
      if (!(seg.flags & TCP_ACK)) flow.synFrom = dir;
    }
    if (seg.flags & (TCP_FIN | TCP_RST)) {
      half.closeTs ??= seg.ts;
      if (seg.flags & TCP_FIN) half.fin = true;
      if (seg.flags & TCP_RST) half.rst = true;
    }
    if (seg.payload.length) half.segs.push({ seq: seg.seq, payload: seg.payload });
  }

  const out: TcpStream[] = [];
  for (const f of flows.values()) {
    const ab = assemble(f.ab);
    const ba = assemble(f.ba);
    // Client = whoever sent the bare SYN; else whoever sent a ClientHello; else the higher port.
    let clientIsA: boolean;
    if (f.synFrom) clientIsA = f.synFrom === "a";
    else if (looksLikeClientHello(ab.data) !== looksLikeClientHello(ba.data)) clientIsA = looksLikeClientHello(ab.data);
    else clientIsA = f.a.port > f.b.port;
    const [c, s] = clientIsA ? [f.ab, f.ba] : [f.ba, f.ab];
    const [cd, sd] = clientIsA ? [ab, ba] : [ba, ab];
    let closedBy: "client" | "server" | undefined;
    if (c.closeTs !== undefined || s.closeTs !== undefined) {
      closedBy = (c.closeTs ?? Infinity) <= (s.closeTs ?? Infinity) ? "client" : "server";
    }
    out.push({
      client: clientIsA ? f.a : f.b,
      server: clientIsA ? f.b : f.a,
      toServer: cd.data,
      toClient: sd.data,
      gap: cd.gap || sd.gap,
      closedBy,
      reset: c.rst || s.rst,
      start: f.start,
    });
  }
  return out.sort((x, y) => x.start - y.start);
}
