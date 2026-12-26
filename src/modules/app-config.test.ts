import { describe, it, expect } from "vitest";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { makeProtoXml, makeZip, type ProtoXmlElement } from "../test/builders.js";
import type { Platform } from "../core/types.js";
import { readArtifactUnits } from "../formats/artifact.js";
import { analyzeInfoPlist } from "../formats/infoplist.js";
import { parsePlist } from "../formats/plist.js";
import { parseProtoXml } from "../formats/protoxml.js";
import { androidManifestExposure } from "./android/manifest-exposure.js";
import { iosAppConfig } from "./ios/app-config.js";

/** `plutil -convert binary1` output for a small Info.plist: the form Xcode ships. */
const BINARY_PLIST = Buffer.from(
  "YnBsaXN0MDDaAQIDBAUGBwgJCgsMDQ4REBMUFRtVUmF0aW9fEBJDRkJ1bmRsZUlkZW50aWZpZXJUQmxvYl8QFk5TQXBwVHJhbnNwb3J0U2VjdXJpdHlVQnVpbGRfEBRVSUZpbGVTaGFyaW5nRW5hYmxlZFRXaGVuXENGQnVuZGxlTmFtZV8QEENGQnVuZGxlVVJMVHlwZXNfEBNDRkJ1bmRsZVBhY2thZ2VUeXBlIz/4AAAAAAAAXxAPY29tLmV4YW1wbGUuYXBwQwABAtEPEF8QFk5TQWxsb3dzQXJiaXRyYXJ5TG9hZHMJE//////////5CTNBx4O2koAAAGll5Wcsip4AIAAmACAAYQBwAHChFtEXGF8QEkNGQnVuZGxlVVJMU2NoZW1lc6IZGlVteWFwcFVodHRwc1RBUFBMAAgAHQAjADgAPQBWAFwAcwB4AIUAmACuALcAyQDNANAA6QDqAPMA9AD9ARABEgEVASoBLQEzATkAAAAAAAACAQAAAAAAAAAcAAAAAAAAAAAAAAAAAAABPg==",
  "base64",
);

const plist = (body: string) => Buffer.from(`<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n<dict>${body}</dict>\n</plist>`);
const ats = (body: string) => plist(`<key>NSAppTransportSecurity</key><dict>${body}</dict>`);

async function put(files: Record<string, Buffer | string>): Promise<string> {
  const root = await mkdtemp(path.join(tmpdir(), "are-config-"));
  for (const [name, data] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(root, name)), { recursive: true });
    await writeFile(path.join(root, name), data);
  }
  return root;
}
const zip = async (name: string, files: Record<string, Buffer>) =>
  path.join(await put({ [name]: makeZip(Object.entries(files).map(([n, data]) => ({ name: n, data }))) }), name);

describe("property lists", () => {
  it("reads what plutil writes in binary form", () => {
    expect(parsePlist(BINARY_PLIST)).toEqual({
      CFBundleIdentifier: "com.example.app",
      CFBundleName: "日本語 & app",
      CFBundlePackageType: "APPL",
      UIFileSharingEnabled: true,
      Build: -7,
      Ratio: 1.5,
      When: new Date("2026-01-02T03:04:05Z"),
      Blob: Buffer.from([0, 1, 2]),
      NSAppTransportSecurity: { NSAllowsArbitraryLoads: true },
      CFBundleURLTypes: [{ CFBundleURLSchemes: ["myapp", "https"] }],
    });
  });

  it("reads XML with comments, entities, CDATA and empty elements", () => {
    const text = "<!-- <key>x</key> --><key>a&amp;b</key><string>&#x41;<![CDATA[</string>&amp;]]></string><key>e</key><array/><key>s</key><string/><key>__proto__</key><dict/>";
    const v = parsePlist(plist(text)) as Record<string, unknown>;
    expect(Object.keys(v)).toEqual(["a&b", "e", "s", "__proto__"]);
    expect([v["a&b"], v.e, v.s]).toEqual(["A</string>&amp;", [], ""]);
  });

  it("refuses cycles, runaway sharing and junk instead of hanging", () => {
    // Forty arrays, each holding the next one twice: 2^40 values once expanded.
    const objects = Array.from({ length: 40 }, (_, i) => Buffer.from([0xa2, i + 1, i + 1]));
    objects.push(Buffer.from([0x09]));
    const cyclic = [Buffer.from([0xa1, 0])];
    for (const list of [objects, cyclic]) {
      const offsets: number[] = [];
      let at = 8;
      for (const o of list) {
        offsets.push(at);
        at += o.length;
      }
      const trailer = Buffer.alloc(32);
      trailer[6] = trailer[7] = 1;
      trailer.writeBigUInt64BE(BigInt(list.length), 8);
      trailer.writeBigUInt64BE(BigInt(at), 24);
      const file = Buffer.concat([Buffer.from("bplist00"), ...list, Buffer.from(offsets), trailer]);
      expect(() => parsePlist(file)).toThrow(/too large or too deeply nested/);
    }
    expect(() => parsePlist(Buffer.from("not a plist"))).toThrow();
    expect(() => parsePlist(BINARY_PLIST.subarray(0, 60))).toThrow();
  });
});

describe("Info.plist facts", () => {
  const facts = (b: Buffer) => analyzeInfoPlist(parsePlist(b))!;

  it("knows that a narrower key switches NSAllowsArbitraryLoads off", () => {
    expect(facts(ats("<key>NSAllowsArbitraryLoads</key><true/>"))).toMatchObject({ arbitraryLoads: true });
    expect(facts(ats("<key>NSAllowsArbitraryLoads</key><true/><key>NSAllowsLocalNetworking</key><false/>"))).toMatchObject({
      arbitraryLoads: false,
      partialLoads: [],
    });
  });

  it("reads per-domain exceptions, legacy key names included, and ignores localhost", () => {
    const domain = (name: string, body: string) => `<key>${name}</key><dict>${body}</dict>`;
    const f = facts(
      ats(
        `<key>NSExceptionDomains</key><dict>${domain("localhost", "<key>NSExceptionAllowsInsecureHTTPLoads</key><true/>")}${domain("old.example.com", "<key>NSTemporaryExceptionAllowsInsecureHTTPLoads</key><true/>")}${domain("tls.example.com", "<key>NSExceptionMinimumTLSVersion</key><string>TLSv1.0</string><key>NSExceptionRequiresForwardSecrecy</key><false/>")}</dict>`,
      ),
    );
    expect(f.domains).toEqual([
      { domain: "old.example.com", insecureHttp: true, weakTls: [] },
      { domain: "tls.example.com", insecureHttp: false, weakTls: ["allows TLSv1.0", "no forward secrecy required"] },
    ]);
  });
});

const suffixes = (id: string, findings: { id: string }[]) => findings.map((f) => f.id.slice(id.length + 1));

describe("ios.app-config", () => {
  const run = async (p: string) => iosAppConfig.diagnose({ path: p, platform: "ios" as Platform, kind: "ipa" });

  it("reads the app's and its extensions' plists in an .ipa, not its frameworks'", async () => {
    const ipa = await zip("a.ipa", {
      "Payload/App.app/Info.plist": BINARY_PLIST,
      "Payload/App.app/PlugIns/Share.appex/Info.plist": ats("<key>NSAllowsArbitraryLoadsInWebContent</key><true/>"),
      "Payload/App.app/Frameworks/Sdk.framework/Info.plist": ats("<key>NSAllowsArbitraryLoads</key><true/>"),
    });
    const findings = await run(ipa);
    expect(suffixes(iosAppConfig.id, findings)).toEqual(["ats-disabled", "ats-relaxed", "file-sharing", "url-schemes"]);
    expect(findings[0].evidence).toEqual(["Payload/App.app/Info.plist"]);
    expect(findings[1].evidence).toEqual(["NSAllowsArbitraryLoadsInWebContent (Payload/App.app/PlugIns/Share.appex/Info.plist)"]);
    expect(findings[3].evidence).toEqual(["myapp:// (Payload/App.app/Info.plist)"]);
  });

  it("reads a source tree, skipping tests, other platforms, frameworks and SDK settings", async () => {
    const open = ats("<key>NSAllowsArbitraryLoads</key><true/>");
    const clean = plist("<key>CFBundlePackageType</key><string>APPL</string>");
    const root = await put({
      "ios/Runner/Info.plist": clean,
      "ios/RunnerTests/Info.plist": open,
      "macos/Runner/Info.plist": open,
      "ios/Kit/Info.plist": plist("<key>CFBundlePackageType</key><string>FMWK</string><key>UIFileSharingEnabled</key><true/>"),
      "ios/Runner/GoogleService-Info.plist": open,
    });
    const findings = await run(root);
    expect(suffixes(iosAppConfig.id, findings)).toEqual(["ok"]);
    expect(findings[0].evidence).toEqual(["ios/Runner/Info.plist"]);
  });

  it("says when there is nothing to read", async () => {
    expect(suffixes(iosAppConfig.id, await run(await put({ "main.swift": "" })))).toEqual(["no-plist"]);
    expect(suffixes(iosAppConfig.id, await run(await put({ "Info.plist": "{ old = style; }" })))).toEqual(["unreadable"]);
    expect(suffixes(iosAppConfig.id, await run("/no/such/app.ipa"))).toEqual(["target-missing"]);
  });
});

describe("app bundle manifests", () => {
  const filter = { tag: "intent-filter", children: [{ tag: "action", attrs: { name: "com.example.OPEN" } }] };
  const manifest = (application: ProtoXmlElement["attrs"], components: ProtoXmlElement[]) =>
    makeProtoXml({ tag: "manifest", attrs: { package: "com.example" }, children: [{ tag: "application", attrs: application, children: components }] });

  it("decodes typed, raw and resource-id-only attributes", () => {
    const events = parseProtoXml(manifest({ allowBackup: { raw: "false" }, x: { resourceId: 0x0101000f, value: true }, versionCode: -3 }, []));
    expect(events.map((e) => `${e.type} ${e.tag}`)).toEqual(["start manifest", "start application", "end application", "end manifest"]);
    expect(events[1].attrs).toEqual({ allowBackup: false, debuggable: true, versionCode: -3 });
    expect(() => parseProtoXml(Buffer.from("pb"))).toThrow(/malformed/);
  });

  it("takes app-wide flags from the base module and components from every module", async () => {
    const aab = await zip("a.aab", {
      "base/manifest/AndroidManifest.xml": manifest({ debuggable: true, allowBackup: false }, [
        { tag: "service", attrs: { name: "com.example.Sync", exported: true } },
        { tag: "activity", attrs: { name: "com.example.Inner", exported: false }, children: [filter] },
      ]),
      "feature/manifest/AndroidManifest.xml": manifest({ usesCleartextTraffic: true }, [
        { tag: "receiver", attrs: { name: "com.example.Push" }, children: [filter] },
        { tag: "service", attrs: { name: "com.example.Sync", exported: true } },
      ]),
    });
    const findings = await androidManifestExposure.diagnose({ path: aab, platform: "android", kind: "apk" });
    expect(suffixes(androidManifestExposure.id, findings)).toEqual(["debuggable", "exported-components"]);
    expect(findings[0].evidence).toEqual(["base/manifest/AndroidManifest.xml (app bundle)"]);
    expect(findings[1].evidence).toEqual(["service com.example.Sync", "receiver com.example.Push (implicit)"]);
  });

  it("feeds a bundle's resources to the string scanners as it does an APK's", async () => {
    const aab = await zip("a.aab", {
      "base/manifest/AndroidManifest.xml": manifest({}, []),
      "base/res/xml/network_security_config.xml": makeProtoXml({ tag: "network-security-config", children: [{ tag: "pin-set" }] }),
      "base/resources.pb": Buffer.from("resource strings"),
      "base/assets/config.json": Buffer.from('{"endpoint":"https://api.example.com"}'),
      "base/assets/logo.png": Buffer.from("png"),
    });
    const units = await readArtifactUnits(aab, "apk", { includeResources: true });
    expect(units.map((u) => u.name)).toEqual([
      "base/manifest/AndroidManifest.xml",
      "base/res/xml/network_security_config.xml",
      "base/resources.pb",
      "base/assets/config.json",
    ]);
    expect(units[1].text).toContain("pin-set");
  });
});
