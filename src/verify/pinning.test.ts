import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { analyzeCapture, pinningFindings, verdictsByHost } from "./pinning.js";
import { readCapture, tcpStreams } from "../formats/pcap.js";
import { detectKind } from "../formats/artifact.js";
import {
  MITM_CERT_DER,
  alert,
  appData,
  ccs,
  clientHello,
  makeFrames,
  makePcap,
  makePcapng,
  serverHello,
  tlsRecord,
  type PcapConn,
} from "../test/builders.js";

const FIN = 0x11; // FIN|ACK
const C: [string, number] = ["10.0.2.15", 51000];
const S: [string, number] = ["203.0.113.10", 443];
const conn = (port: number, steps: PcapConn["steps"]): PcapConn => ({ client: [C[0], port], server: S, steps });

const tls13Bypassed = (port = 51000) =>
  conn(port, [
    { from: "c", data: clientHello("api.example.com") },
    { from: "s", data: Buffer.concat([serverHello({ tls13: true }), ccs(), appData(900)]) },
    { from: "c", data: Buffer.concat([ccs(), appData(53)]) }, // Finished
    { from: "c", data: appData(310) }, // the request
    { from: "s", data: appData(500) },
  ]);

const tls13EncryptedAlert = (port: number) =>
  conn(port, [
    { from: "c", data: clientHello("pinned.example.com") },
    { from: "s", data: Buffer.concat([serverHello({ tls13: true }), appData(900)]) },
    { from: "c", data: appData(19) },
    { from: "c", flags: FIN },
  ]);

const tls12Alert = (port: number) =>
  conn(port, [
    { from: "c", data: clientHello("legacy.example.com") },
    { from: "s", data: serverHello({ tls13: false, cert: MITM_CERT_DER }) },
    { from: "c", data: alert(48) },
    { from: "c", flags: FIN },
  ]);

const tls12Bypassed = (port: number) =>
  conn(port, [
    { from: "c", data: clientHello("old.example.com") },
    { from: "s", data: serverHello({ tls13: false, cert: MITM_CERT_DER }) },
    { from: "c", data: Buffer.concat([tlsRecord(22, Buffer.alloc(70, 1)), ccs(), tlsRecord(22, Buffer.alloc(40, 2))]) },
    { from: "s", data: Buffer.concat([ccs(), tlsRecord(22, Buffer.alloc(40, 3))]) },
    { from: "c", data: appData(200) },
  ]);

const postHandshakeClose = (port: number) =>
  conn(port, [
    { from: "c", data: clientHello("okhttp.example.com") },
    { from: "s", data: Buffer.concat([serverHello({ tls13: true }), appData(900)]) },
    { from: "c", data: appData(53) },
    { from: "c", flags: FIN },
  ]);

const cleartext = (port: number) =>
  ({
    client: [C[0], port],
    server: ["203.0.113.20", 80],
    steps: [{ from: "c", data: Buffer.from("GET /v1/login?token=SECRET HTTP/1.1\r\nHost: plain.example.com\r\n\r\n") }],
  }) satisfies PcapConn;

describe("pcap reading", () => {
  it("reads pcap and pcapng and reassembles out-of-order and retransmitted segments", () => {
    const frames = makeFrames([
      conn(51000, [
        { from: "c", data: Buffer.from("hello "), retransmit: true },
        { from: "c", data: Buffer.from("world") },
      ]),
    ]);
    // frames: SYN, SYN-ACK, "hello ", "hello " (retransmit), "world".
    // Deliver "world" first: reassembly must order by sequence number.
    [frames[2], frames[4]] = [frames[4], frames[2]];
    for (const cap of [makePcap(frames), makePcapng(frames)]) {
      const streams = tcpStreams(readCapture(cap));
      expect(streams).toHaveLength(1);
      expect(streams[0].client).toEqual({ host: "10.0.2.15", port: 51000 });
      expect(streams[0].toServer.toString()).toBe("hello world");
      expect(streams[0].gap).toBe(false);
    }
  });

  it("detects captures by magic", async () => {
    const d = await mkdtemp(path.join(tmpdir(), "are-pcap-"));
    const f = path.join(d, "session.dump");
    await writeFile(f, makePcapng(makeFrames([tls13Bypassed()])));
    expect(await detectKind(f, false)).toBe("capture");
  });

  it("rejects non-captures", () => {
    expect(() => readCapture(Buffer.from("not a capture at all"))).toThrow(/pcap/);
  });
});

describe("pinning verdicts", () => {
  const cap = makePcap(
    makeFrames([tls13Bypassed(), tls13EncryptedAlert(51001), tls12Alert(51002), tls12Bypassed(51003), postHandshakeClose(51004), cleartext(51005)]),
  );

  it("classifies each TLS connection", () => {
    const a = analyzeCapture(cap);
    const by = Object.fromEntries(a.tls.map((t) => [t.sni, t]));
    expect(by["api.example.com"]).toMatchObject({ outcome: "bypassed", version: "TLS1.3", alpn: ["h2"] });
    expect(by["pinned.example.com"]).toMatchObject({ outcome: "enforced", version: "TLS1.3" });
    expect(by["legacy.example.com"]).toMatchObject({ outcome: "enforced", version: "TLS1.2", alert: "unknown_ca", interceptor: "mitmproxy" });
    expect(by["legacy.example.com"].certificate?.issuer).toContain("mitmproxy");
    expect(by["old.example.com"]).toMatchObject({ outcome: "bypassed", version: "TLS1.2" });
    expect(by["okhttp.example.com"]).toMatchObject({ outcome: "enforced" });
    expect(by["okhttp.example.com"].reason).toMatch(/post-handshake/);
  });

  it("reports cleartext HTTP without query strings", () => {
    const a = analyzeCapture(cap);
    expect(a.cleartext).toEqual([expect.objectContaining({ request: "GET /v1/login", host: "plain.example.com" })]);
    expect(JSON.stringify(a)).not.toContain("SECRET");
  });

  it("filters by host pattern", () => {
    const a = analyzeCapture(cap, { hosts: ["*.example.com"] });
    expect(a.tls).toHaveLength(5);
    expect(analyzeCapture(cap, { hosts: ["pinned.*"] }).tls.map((t) => t.sni)).toEqual(["pinned.example.com"]);
  });

  it("turns verdicts into findings under the platform's pinning module", () => {
    const a = analyzeCapture(cap);
    expect(verdictsByHost(a).find((v) => v.host === "api.example.com")?.outcome).toBe("bypassed");
    const f = pinningFindings(a, "android");
    const ids = f.map((x) => x.id);
    expect(ids).toEqual(
      expect.arrayContaining(["android.ssl-pinning.capture-bypassed", "android.ssl-pinning.capture-enforced", "android.ssl-pinning.capture-cleartext"]),
    );
    expect(f.find((x) => x.id.endsWith("capture-bypassed"))?.severity).toBe("high");
    expect(pinningFindings(a, "web")[0].id.startsWith("common.pinning-evidence.")).toBe(true);
  });

  it("says so when there is no TLS at all", () => {
    const a = analyzeCapture(makePcap(makeFrames([conn(52000, [{ from: "c", data: Buffer.from("SSH-2.0-x\r\n") }])])));
    expect(pinningFindings(a, "ios").map((f) => f.id)).toEqual(["ios.ssl-pinning.capture-no-tls"]);
  });

  it("is inconclusive when the server never answered", () => {
    const a = analyzeCapture(makePcap(makeFrames([conn(53000, [{ from: "c", data: clientHello("silent.example.com") }])])));
    expect(a.tls[0]).toMatchObject({ outcome: "inconclusive" });
  });
});
