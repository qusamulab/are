import { X509Certificate } from "node:crypto";
import { readFile } from "node:fs/promises";
import { findingKit } from "../core/finding.js";
import type { Finding, Platform } from "../core/types.js";
import { readCapture, tcpStreams, type TcpStream } from "../formats/pcap.js";
import {
  ALERT_NAMES,
  CT_ALERT,
  CT_APPLICATION_DATA,
  CT_CHANGE_CIPHER_SPEC,
  handshakeMessages,
  parseCertificateChain,
  parseClientHello,
  parseServerHelloVersion,
  tlsRecords,
  type TlsRecord,
  type TlsVersion,
} from "../formats/tls.js";

/**
 * Capture-based certificate-pinning evidence.
 *
 * Static checks can only say "pinning code is present". This answers the
 * question that matters: *when the app's traffic goes through an intercepting
 * proxy (mitmproxy, Burp, Charles…) whose CA the device trusts, does the app
 * still talk?* Record the device side of that session as pcap/pcapng and, per
 * TLS connection, this decides:
 *
 *  - **bypassed** — the client completed the handshake with the proxy and sent
 *    application data through it: pinning is absent or was defeated.
 *  - **enforced** — the client aborted: a certificate alert, an encrypted alert
 *    instead of Finished, or it closed right after the handshake without
 *    sending a request (post-handshake pin checks like OkHttp's).
 *  - **inconclusive** — the capture doesn't show enough (no server reply, a
 *    gap in the stream, or it ended mid-connection).
 *
 * Only plaintext TLS framing is read; nothing is decrypted.
 */

export type PinningOutcome = "bypassed" | "enforced" | "inconclusive";

export interface TlsConnection {
  client: string;
  server: string;
  /** SNI host name, when the client sent one. */
  sni?: string;
  alpn: string[];
  version: TlsVersion;
  outcome: PinningOutcome;
  reason: string;
  /** Plaintext alert the client sent, if any. */
  alert?: string;
  /** Leaf certificate the server presented (TLS ≤ 1.2 only; encrypted in 1.3). */
  certificate?: { subject: string; issuer: string; fingerprint256: string };
  /** Issuer looks like a known interception proxy CA. */
  interceptor?: string;
  /** Encrypted bytes the client sent after the handshake. */
  clientAppBytes: number;
}

export interface CleartextConnection {
  client: string;
  server: string;
  /** First request line, e.g. "GET /v1/login" (query string dropped). */
  request: string;
  host?: string;
}

export interface CaptureAnalysis {
  packets: number;
  tcpConnections: number;
  tls: TlsConnection[];
  cleartext: CleartextConnection[];
}

export interface CaptureOptions {
  /** Only judge connections whose SNI / server address matches (`*` wildcard). */
  hosts?: string[];
}

const INTERCEPTORS = /mitmproxy|portswigger|burp|charles|fiddler|do_not_trust|proxyman|http ?toolkit|owasp|zap root|telerik|packet ?capture/i;

const ep = (e: { host: string; port: number }) => (e.host.includes(":") ? `[${e.host}]:${e.port}` : `${e.host}:${e.port}`);

function globMatch(value: string, pattern: string): boolean {
  const re = new RegExp("^" + pattern.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$", "i");
  return re.test(value);
}

/** Records up to (not including) the first ChangeCipherSpec — the plaintext part of a ≤1.2 handshake. */
function beforeCcs(records: TlsRecord[]): TlsRecord[] {
  const i = records.findIndex((r) => r.type === CT_CHANGE_CIPHER_SPEC);
  return i === -1 ? records : records.slice(0, i);
}

function describeCert(der: Buffer): TlsConnection["certificate"] | undefined {
  try {
    const c = new X509Certificate(der);
    return { subject: c.subject.replace(/\n/g, ", "), issuer: c.issuer.replace(/\n/g, ", "), fingerprint256: c.fingerprint256 };
  } catch {
    return undefined;
  }
}

/** Classify one TCP stream; null if it isn't TLS. */
export function classifyTls(stream: TcpStream): TlsConnection | null {
  const c = tlsRecords(stream.toServer);
  const s = tlsRecords(stream.toClient);
  const cHello = handshakeMessages(beforeCcs(c).slice(0, 4)).find((m) => m.type === 1);
  if (!cHello) return null;
  const hello = parseClientHello(cHello.body) ?? { alpn: [] };
  const base = {
    client: ep(stream.client),
    server: ep(stream.server),
    sni: hello.sni,
    alpn: hello.alpn,
  };

  const sPlain = handshakeMessages(beforeCcs(s).filter((r) => r.type !== CT_APPLICATION_DATA));
  const sHello = sPlain.find((m) => m.type === 2);
  const appRecords = c.filter((r) => r.type === CT_APPLICATION_DATA);
  const clientAppBytes = appRecords.reduce((n, r) => n + r.body.length, 0);
  const plainAlert = beforeCcs(c).find((r) => r.type === CT_ALERT && r.body.length === 2);
  const alert = plainAlert ? ALERT_NAMES[plainAlert.body[1]] ?? `alert ${plainAlert.body[1]}` : undefined;
  const closedByClient = stream.closedBy === "client";

  if (!sHello) {
    const serverAlert = s.find((r) => r.type === CT_ALERT);
    return {
      ...base,
      version: "unknown",
      outcome: "inconclusive",
      reason: serverAlert ? "the server/proxy refused the handshake" : "no ServerHello in the capture",
      clientAppBytes,
    };
  }
  const version = parseServerHelloVersion(sHello.body);
  const cert = version === "TLS1.3" ? undefined : sPlain.filter((m) => m.type === 11).map((m) => parseCertificateChain(m.body)[0]).find(Boolean);
  const certificate = cert ? describeCert(cert) : undefined;
  const interceptor = certificate && INTERCEPTORS.exec(certificate.issuer)?.[0];
  const conn = { ...base, version, certificate, interceptor, alert, clientAppBytes };

  if (alert) return { ...conn, outcome: "enforced", reason: `client rejected the certificate (${alert})` };

  if (version === "TLS1.3") {
    // Client's first encrypted record is Finished (≥ 49 bytes) or an alert (~19 bytes).
    if (appRecords.length >= 2) return { ...conn, outcome: "bypassed", reason: "handshake completed and the client sent application data" };
    if (appRecords.length === 1 && appRecords[0].body.length <= 24) {
      return { ...conn, outcome: "enforced", reason: "client sent an encrypted alert instead of Finished" };
    }
    if (appRecords.length === 1) {
      return closedByClient || stream.reset
        ? { ...conn, outcome: "enforced", reason: "client finished the handshake, then closed without sending a request (post-handshake pin check)" }
        : { ...conn, outcome: "inconclusive", reason: "handshake completed but no request was seen before the capture ended" };
    }
  } else {
    const sentCcs = c.some((r) => r.type === CT_CHANGE_CIPHER_SPEC);
    if (appRecords.length >= 1) return { ...conn, outcome: "bypassed", reason: "handshake completed and the client sent application data" };
    if (sentCcs && (closedByClient || stream.reset)) {
      return { ...conn, outcome: "enforced", reason: "client finished the handshake, then closed without sending a request (post-handshake pin check)" };
    }
  }
  if (closedByClient || stream.reset) return { ...conn, outcome: "enforced", reason: "client aborted the handshake" };
  return { ...conn, outcome: "inconclusive", reason: stream.gap ? "the capture has gaps in this connection" : "the connection did not get far enough to judge" };
}

const HTTP_REQUEST = /^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) (\S+) HTTP\/1\.[01]\r?\n/;

function classifyCleartext(stream: TcpStream): CleartextConnection | null {
  const head = stream.toServer.toString("latin1", 0, Math.min(stream.toServer.length, 4096));
  const m = HTTP_REQUEST.exec(head);
  if (!m) return null;
  const host = /\r?\nhost:\s*([^\r\n]+)/i.exec(head)?.[1]?.trim();
  // Never echo query strings: they routinely carry tokens.
  return { client: ep(stream.client), server: ep(stream.server), request: `${m[1]} ${m[2].split("?")[0]}`, host };
}

/** Analyse a capture buffer. */
export function analyzeCapture(buf: Buffer, opts: CaptureOptions = {}): CaptureAnalysis {
  const packets = readCapture(buf);
  const streams = tcpStreams(packets);
  const wanted = (names: (string | undefined)[]) =>
    !opts.hosts?.length || names.some((n) => n && opts.hosts!.some((p) => globMatch(n, p)));
  const tls: TlsConnection[] = [];
  const cleartext: CleartextConnection[] = [];
  for (const st of streams) {
    const t = classifyTls(st);
    if (t) {
      if (wanted([t.sni, st.server.host])) tls.push(t);
      continue;
    }
    const h = classifyCleartext(st);
    if (h && wanted([h.host?.replace(/:\d+$/, ""), st.server.host])) cleartext.push(h);
  }
  return { packets: packets.length, tcpConnections: streams.length, tls, cleartext };
}

export async function analyzeCaptureFile(file: string, opts: CaptureOptions = {}): Promise<CaptureAnalysis> {
  return analyzeCapture(await readFile(file), opts);
}

export interface HostVerdict {
  host: string;
  outcome: PinningOutcome;
  connections: number;
  versions: TlsVersion[];
  clientAppBytes: number;
  interceptor?: string;
  reasons: string[];
}

/**
 * Per-host verdict: any bypassed connection makes the host bypassed (one
 * request through the proxy is a leak); else any enforced → enforced.
 */
export function verdictsByHost(a: CaptureAnalysis): HostVerdict[] {
  const by = new Map<string, TlsConnection[]>();
  for (const c of a.tls) {
    const host = c.sni ?? c.server;
    by.set(host, [...(by.get(host) ?? []), c]);
  }
  return [...by.entries()]
    .map(([host, cs]) => {
      const outcome: PinningOutcome = cs.some((c) => c.outcome === "bypassed")
        ? "bypassed"
        : cs.some((c) => c.outcome === "enforced")
          ? "enforced"
          : "inconclusive";
      return {
        host,
        outcome,
        connections: cs.length,
        versions: [...new Set(cs.map((c) => c.version))],
        clientAppBytes: cs.reduce((n, c) => n + c.clientAppBytes, 0),
        interceptor: cs.find((c) => c.interceptor)?.interceptor,
        reasons: [...new Set(cs.filter((c) => c.outcome === outcome).map((c) => c.reason))],
      };
    })
    .sort((x, y) => x.host.localeCompare(y.host));
}

/** The static module whose remedy applies; capture findings are filed under it. */
function pinningModuleFor(platform: Platform): string {
  return platform === "android" || platform === "ios" || platform === "harmonyos"
    ? `${platform}.ssl-pinning`
    : "common.pinning-evidence";
}

const THREATS = ["mitmproxy", "Burp Suite", "Charles", "Frida SSL unpinning", "objection"];

/** Turn a capture analysis into report findings for `diagnose --capture`. */
export function pinningFindings(a: CaptureAnalysis, platform: Platform): Finding[] {
  const moduleId = pinningModuleFor(platform);
  const kit = findingKit(moduleId, platform, THREATS);
  const verdicts = verdictsByHost(a);
  const line = (v: HostVerdict) =>
    `${v.host} — ${v.connections} conn, ${v.versions.join("/")}${v.clientAppBytes ? `, ${v.clientAppBytes} B sent` : ""}${v.interceptor ? `, cert by ${v.interceptor}` : ""}`;
  const findings: Finding[] = [];

  const bypassed = verdicts.filter((v) => v.outcome === "bypassed");
  const enforced = verdicts.filter((v) => v.outcome === "enforced");
  const unclear = verdicts.filter((v) => v.outcome === "inconclusive");
  if (bypassed.length) {
    findings.push(
      kit.make({
        suffix: "capture-bypassed",
        title: `Traffic flowed through the interception proxy (${bypassed.length} host(s))`,
        severity: "high",
        description:
          "In the capture, the app completed TLS handshakes with the intercepting proxy and sent application data through it. Anyone who can get a CA onto the device (or hook the TLS stack) reads and edits this traffic.",
        evidence: bypassed.slice(0, 20).map(line),
        remediation: `Pin these hosts' public keys; re-record the capture and expect "enforced". ${platform === "android" || platform === "ios" || platform === "harmonyos" ? `\`are protect --module ${moduleId}\` emits a pinning config.` : ""}`.trim(),
      }),
    );
  }
  if (enforced.length) {
    findings.push(
      kit.info(
        "capture-enforced",
        `Pinning held against the proxy (${enforced.length} host(s))`,
        "The client refused to talk through the intercepting proxy for these hosts.",
        enforced.slice(0, 20).map((v) => `${line(v)}: ${v.reasons[0]}`),
      ),
    );
  }
  if (unclear.length) {
    findings.push(
      kit.info(
        "capture-inconclusive",
        `Capture inconclusive for ${unclear.length} host(s)`,
        "These connections didn't get far enough to judge. Record the device side of the session and exercise the app until it makes requests.",
        unclear.slice(0, 20).map((v) => `${line(v)}: ${v.reasons[0]}`),
      ),
    );
  }
  if (a.cleartext.length) {
    findings.push(
      kit.make({
        suffix: "capture-cleartext",
        title: `Cleartext HTTP in the capture (${a.cleartext.length} connection(s))`,
        severity: "medium",
        description: "Requests were sent without TLS; pinning cannot protect them and anyone on the path can read or alter them.",
        evidence: a.cleartext.slice(0, 20).map((h) => `${h.host ?? h.server} ${h.request}`),
        remediation: "Serve these endpoints over HTTPS and disable cleartext traffic in the app's network config.",
      }),
    );
  }
  if (findings.length === 0) {
    findings.push(
      kit.info(
        "capture-no-tls",
        "No TLS connections in the capture",
        `Read ${a.packets} packet(s) and ${a.tcpConnections} TCP connection(s); none carried a TLS handshake (for the selected hosts, if --host was given).`,
      ),
    );
  }
  return findings;
}

/** Read a capture and produce `diagnose` findings. */
export async function capturePinningFindings(file: string, platform: Platform, opts: CaptureOptions = {}): Promise<Finding[]> {
  return pinningFindings(await analyzeCaptureFile(file, opts), platform);
}
