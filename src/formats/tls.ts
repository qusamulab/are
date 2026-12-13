/**
 * TLS record and handshake parsing — the plaintext parts only.
 *
 * From a reassembled TCP stream this recovers what an observer on the wire can
 * see: the ClientHello's SNI/ALPN, the negotiated version, (TLS ≤ 1.2) the
 * server certificate chain, plaintext alerts, and how many encrypted records
 * each side sent. That is enough to tell whether a client finished a handshake
 * with an intercepting proxy and then sent application data through it.
 */

export const CT_CHANGE_CIPHER_SPEC = 20;
export const CT_ALERT = 21;
export const CT_HANDSHAKE = 22;
export const CT_APPLICATION_DATA = 23;

export interface TlsRecord {
  type: number;
  version: number;
  body: Buffer;
}

/** Split a stream into TLS records; stops at the first non-TLS or incomplete record. */
export function tlsRecords(stream: Buffer, max = 100_000): TlsRecord[] {
  const out: TlsRecord[] = [];
  let p = 0;
  while (p + 5 <= stream.length && out.length < max) {
    const type = stream[p];
    const version = stream.readUInt16BE(p + 1);
    const len = stream.readUInt16BE(p + 3);
    if (type < 20 || type > 24 || stream[p + 1] !== 0x03 || len > 18432) break;
    if (p + 5 + len > stream.length) break;
    out.push({ type, version, body: stream.subarray(p + 5, p + 5 + len) });
    p += 5 + len;
  }
  return out;
}

export interface HandshakeMessage {
  type: number;
  body: Buffer;
}

/** Concatenate plaintext handshake records and split them into messages. */
export function handshakeMessages(records: TlsRecord[]): HandshakeMessage[] {
  const buf = Buffer.concat(records.filter((r) => r.type === CT_HANDSHAKE).map((r) => r.body));
  const out: HandshakeMessage[] = [];
  let p = 0;
  while (p + 4 <= buf.length) {
    const type = buf[p];
    const len = buf.readUIntBE(p + 1, 3);
    if (p + 4 + len > buf.length) break;
    out.push({ type, body: buf.subarray(p + 4, p + 4 + len) });
    p += 4 + len;
  }
  return out;
}

export interface ClientHello {
  sni?: string;
  alpn: string[];
}

/** Walk a hello's extension block, calling `fn(type, data)` for each. */
function extensions(body: Buffer, start: number, fn: (type: number, data: Buffer) => void): void {
  if (start + 2 > body.length) return;
  const end = Math.min(body.length, start + 2 + body.readUInt16BE(start));
  let p = start + 2;
  while (p + 4 <= end) {
    const type = body.readUInt16BE(p);
    const len = body.readUInt16BE(p + 2);
    if (p + 4 + len > end) break;
    fn(type, body.subarray(p + 4, p + 4 + len));
    p += 4 + len;
  }
}

export function parseClientHello(body: Buffer): ClientHello | null {
  // version(2) random(32) session_id(1+n) cipher_suites(2+n) compression(1+n) extensions
  let p = 34;
  if (p >= body.length) return null;
  p += 1 + body[p];
  if (p + 2 > body.length) return null;
  p += 2 + body.readUInt16BE(p);
  if (p >= body.length) return null;
  p += 1 + body[p];
  const hello: ClientHello = { alpn: [] };
  extensions(body, p, (type, data) => {
    if (type === 0 && data.length >= 5 && data[2] === 0) {
      const len = data.readUInt16BE(3);
      hello.sni = data.toString("ascii", 5, 5 + len);
    } else if (type === 16 && data.length >= 2) {
      let q = 2;
      while (q < data.length) {
        const l = data[q];
        hello.alpn.push(data.toString("ascii", q + 1, q + 1 + l));
        q += 1 + l;
      }
    }
  });
  return hello;
}

export type TlsVersion = "TLS1.0" | "TLS1.1" | "TLS1.2" | "TLS1.3" | "unknown";

const VERSIONS: Record<number, TlsVersion> = { 0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3" };

/** Negotiated version from a ServerHello (honours supported_versions for TLS 1.3). */
export function parseServerHelloVersion(body: Buffer): TlsVersion {
  if (body.length < 38) return "unknown";
  let version = body.readUInt16BE(0);
  let p = 34;
  p += 1 + body[p]; // session id
  p += 2 + 1; // cipher suite + compression
  extensions(body, p, (type, data) => {
    if (type === 43 && data.length >= 2) version = data.readUInt16BE(0);
  });
  return VERSIONS[version] ?? "unknown";
}

/** DER certificates from a TLS ≤ 1.2 Certificate message. */
export function parseCertificateChain(body: Buffer): Buffer[] {
  const out: Buffer[] = [];
  if (body.length < 3) return out;
  const end = Math.min(body.length, 3 + body.readUIntBE(0, 3));
  let p = 3;
  while (p + 3 <= end) {
    const len = body.readUIntBE(p, 3);
    if (p + 3 + len > end) break;
    out.push(body.subarray(p + 3, p + 3 + len));
    p += 3 + len;
  }
  return out;
}

/** TLS alert descriptions that mean "I don't trust your certificate". */
export const ALERT_NAMES: Record<number, string> = {
  0: "close_notify",
  10: "unexpected_message",
  40: "handshake_failure",
  42: "bad_certificate",
  43: "unsupported_certificate",
  44: "certificate_revoked",
  45: "certificate_expired",
  46: "certificate_unknown",
  48: "unknown_ca",
  49: "access_denied",
  50: "decode_error",
  51: "decrypt_error",
  70: "protocol_version",
  80: "internal_error",
  90: "user_canceled",
  112: "unrecognized_name",
  116: "certificate_required",
};
