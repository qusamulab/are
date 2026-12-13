import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { makeAsar, makeDex, makePe, makeWasm, makeZip } from "../test/builders.js";
import { entropy, findSecrets, redact } from "../analysis/secrets.js";
import { evaluatePolicy, extractPolicies } from "../analysis/csp.js";
import { parseAsar, readAsarFile } from "../formats/asar.js";
import { parseWasmSections, wasmDebugFacts } from "../formats/wasm.js";
import { commonSecretLeak } from "./common/secret-leak.js";
import { commonUnityExposure } from "./common/unity-exposure.js";
import { commonFlutterExposure } from "./common/flutter-exposure.js";
import { commonElectronExposure } from "./common/electron-exposure.js";
import { webWasmExposure } from "./web/wasm-exposure.js";
import { webCspCheck } from "./web/csp-check.js";
import { webAutomationDetection } from "./web/automation-detection.js";
import { androidSslPinning } from "./android/ssl-pinning.js";
import { androidEmulatorDetection } from "./android/emulator-detection.js";
import { iosSslPinning } from "./ios/ssl-pinning.js";
import { iosKeychainExposure } from "./ios/keychain-exposure.js";
import type { DefenseModule, Platform, Target } from "../core/types.js";

// Secret-shaped fixtures are assembled at runtime so this file itself contains no
// literal credential (secret scanners / push protection would flag it).
const AWS_KEY = "AK" + "IA" + "ZXCVBNM1234ASDFG";
const GH_TOKEN = "gh" + "p_" + "aB3dE5gH7jK9mN1pQ3sT5vX7zA9cD1fG3hJ5";
const STRIPE = "sk" + "_live_" + "a1B2c3D4e5F6g7H8i9J0";
const ANTHROPIC = "sk-" + "ant-" + "api03-aB3dE5gH7jK9mN1pQ3sT5vX7zA9";
const GOOGLE = "AI" + "za" + "SyA1B2c3D4e5F6g7H8i9J0kLmNoPqRsTuVw";

let dir: string;
beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), "are-cov-"));
});
afterEach(async () => {
  await fs.rm(dir, { recursive: true, force: true });
});

const t = (p: string, platform: Platform): Target => ({ path: p, platform, kind: "x" });
const ids = async (m: DefenseModule, p: string, platform: Platform) => (await m.diagnose(t(p, platform))).map((f) => f.id);
const write = async (rel: string, data: string | Buffer) => {
  const full = path.join(dir, rel);
  await fs.mkdir(path.dirname(full), { recursive: true });
  await fs.writeFile(full, data);
  return full;
};

describe("secrets", () => {
  it("recognises provider formats, redacts, and does not double-count", () => {
    const text = `a="${AWS_KEY}" b="${GH_TOKEN}" c="${STRIPE}" d="${ANTHROPIC}"`;
    const found = findSecrets(text);
    expect(found.map((f) => f.rule.id).sort()).toEqual(["anthropic", "aws-access-key", "github-token", "stripe-secret"]);
    // The Anthropic key also matches the looser OpenAI pattern — it must be counted once.
    expect(found.filter((f) => f.rule.id === "openai")).toHaveLength(0);
    for (const f of found) {
      for (const secret of [AWS_KEY, GH_TOKEN, STRIPE, ANTHROPIC]) expect(f.redacted).not.toContain(secret);
      expect(f.redacted).toMatch(/…\[\d+ chars\]$/);
    }
  });

  it("generic assignments need entropy and reject placeholders", () => {
    expect(findSecrets(`const api_key = "Xk9mQ2vL8pR4tZ7wN3bC6yH1"`)).toHaveLength(1);
    expect(findSecrets(`const api_key = "your-api-key-goes-here-12345"`)).toHaveLength(0);
    expect(findSecrets(`password = "aaaaaaaaaaaaaaaaaaaaaaaa"`)).toHaveLength(0); // low entropy
    expect(entropy("aaaa")).toBe(0);
    expect(entropy("abcd")).toBeCloseTo(2);
    expect(redact("-----BEGIN PRIVATE KEY-----", "private-key")).toBe("[private key block]");
  });

  it("module: critical for credentials, never prints the secret, scans .env and artifacts", async () => {
    await write("src/app.js", `fetch(url, {headers:{Authorization:"${GH_TOKEN}"}})`);
    await write(".env", `STRIPE=${STRIPE}\nMAPS=${GOOGLE}\n`);
    const findings = await commonSecretLeak.diagnose(t(dir, "web"));
    const byId = Object.fromEntries(findings.map((f) => [f.id, f]));
    expect(byId["common.secret-leak.credentials"].severity).toBe("critical");
    expect(byId["common.secret-leak.public-keys"].severity).toBe("medium");
    const serialized = JSON.stringify(findings);
    for (const secret of [GH_TOKEN, STRIPE, GOOGLE]) expect(serialized).not.toContain(secret);
    expect(byId["common.secret-leak.credentials"].evidence!.join()).toContain(".env");

    // inside an APK's dex strings
    const apk = path.join(dir, "a.apk");
    await fs.writeFile(apk, makeZip([{ name: "classes.dex", data: Buffer.from(`xx ${AWS_KEY} yy`) }]));
    const f2 = await commonSecretLeak.diagnose(t(apk, "android"));
    expect(f2[0].id).toBe("common.secret-leak.credentials");
  });

  it("module: clean target reports none, with the right caveat", async () => {
    await write("a.js", "console.log('hi')");
    const f = await commonSecretLeak.diagnose(t(dir, "web"));
    expect(f[0].id).toBe("common.secret-leak.none");
    expect(f[0].description).toContain("well-known formats only");
  });
});

describe("unity", () => {
  it("flags plain Mono assemblies and readable IL2CPP metadata; ignores non-Unity", async () => {
    const mono = path.join(dir, "mono.apk");
    await fs.writeFile(
      mono,
      makeZip([{ name: "assets/bin/Data/Managed/Assembly-CSharp.dll", data: makePe({ aslr: true, nx: true, cfg: false, dotnet: true }) }]),
    );
    expect(await ids(commonUnityExposure, mono, "android")).toEqual(["common.unity-exposure.mono-plain"]);

    const il2cpp = path.join(dir, "il2.apk");
    await fs.writeFile(
      il2cpp,
      makeZip([
        { name: "lib/arm64-v8a/libil2cpp.so", data: Buffer.from("elf") },
        { name: "assets/bin/Data/Managed/Metadata/global-metadata.dat", data: Buffer.from([0xaf, 0x1b, 0xb1, 0xfa, 0x1d, 0, 0, 0]) },
      ]),
    );
    const f = await commonUnityExposure.diagnose(t(il2cpp, "android"));
    expect(f.map((x) => x.id)).toEqual(["common.unity-exposure.il2cpp-metadata-plain"]);
    expect(f[0].severity).toBe("medium");

    const enc = path.join(dir, "enc.apk");
    await fs.writeFile(enc, makeZip([{ name: "lib/arm64-v8a/libil2cpp.so", data: Buffer.from("x") }, { name: "assets/global-metadata.dat", data: Buffer.from("ENCRYPTEDDATA") }]));
    expect(await ids(commonUnityExposure, enc, "android")).toEqual(["common.unity-exposure.il2cpp-metadata-altered"]);

    const notUnity = path.join(dir, "plain");
    await fs.mkdir(notUnity);
    await fs.writeFile(path.join(notUnity, "a.txt"), "x");
    expect(await commonUnityExposure.diagnose(t(notUnity, "android"))).toEqual([]);
  });
});

describe("flutter", () => {
  it("flags debug builds, notes AOT, and checks source builds for --obfuscate", async () => {
    const debug = path.join(dir, "debug.apk");
    await fs.writeFile(debug, makeZip([{ name: "lib/arm64-v8a/libflutter.so", data: Buffer.from("x") }, { name: "assets/flutter_assets/kernel_blob.bin", data: Buffer.from("k") }]));
    const f = await commonFlutterExposure.diagnose(t(debug, "android"));
    expect(f[0].id).toBe("common.flutter-exposure.debug-build");
    expect(f[0].severity).toBe("high");

    const aot = path.join(dir, "aot.apk");
    await fs.writeFile(aot, makeZip([{ name: "lib/arm64-v8a/libflutter.so", data: Buffer.from("x") }, { name: "lib/arm64-v8a/libapp.so", data: Buffer.from("y") }]));
    expect(await ids(commonFlutterExposure, aot, "android")).toEqual(["common.flutter-exposure.aot-detected"]);

    const proj = path.join(dir, "proj");
    await fs.mkdir(proj);
    await fs.writeFile(path.join(proj, "pubspec.yaml"), "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n");
    expect(await ids(commonFlutterExposure, proj, "android")).toEqual(["common.flutter-exposure.no-obfuscate"]);
    await fs.mkdir(path.join(proj, ".github/workflows"), { recursive: true });
    await fs.writeFile(path.join(proj, ".github/workflows/ci.yml"), "run: flutter build apk --release --obfuscate --split-debug-info=s");
    expect(await ids(commonFlutterExposure, proj, "android")).toEqual(["common.flutter-exposure.obfuscate-configured"]);

    const other = path.join(dir, "other");
    await fs.mkdir(other);
    await fs.writeFile(path.join(other, "pubspec.yaml"), "name: dart_cli\n");
    expect(await commonFlutterExposure.diagnose(t(other, "android"))).toEqual([]);
  });
});

describe("electron + asar", () => {
  it("parses an asar and reads file contents", () => {
    const buf = makeAsar({ "main.js": "console.log(1)", "lib/util.js": "x=2", "lib/util.js.map": "{}" });
    const asar = parseAsar(buf)!;
    expect(asar.entries.map((e) => e.path).sort()).toEqual(["lib/util.js", "lib/util.js.map", "main.js"]);
    const main = asar.entries.find((e) => e.path === "main.js")!;
    expect(readAsarFile(buf, main)!.toString()).toBe("console.log(1)");
    expect(parseAsar(Buffer.from("not an asar at all, definitely"))).toBeNull();
  });

  it("flags plain asar, shipped maps and unpacked source; credits bytecode", async () => {
    await write("app/resources/app.asar", makeAsar({ "main.js": "x", "main.js.map": "{}" }));
    const f = await ids(commonElectronExposure, path.join(dir, "app"), "windows");
    expect(f).toContain("common.electron-exposure.source-maps");
    expect(f).toContain("common.electron-exposure.asar-plain");

    await write("bc/resources/app.asar", makeAsar({ "main.jsc": "bytecode" }));
    const g = await ids(commonElectronExposure, path.join(dir, "bc"), "macos");
    expect(g).toEqual(["common.electron-exposure.bytecode"]);

    await write("raw/resources/app/package.json", "{}");
    expect(await ids(commonElectronExposure, path.join(dir, "raw"), "windows")).toContain("common.electron-exposure.unpacked-source");

    await write("notelectron/readme.txt", "x");
    expect(await commonElectronExposure.diagnose(t(path.join(dir, "notelectron"), "windows"))).toEqual([]);
  });
});

describe("wasm", () => {
  it("reads section tables", () => {
    const w = makeWasm(["name", ".debug_info"]);
    expect(parseWasmSections(w).map((s) => s.name).filter(Boolean)).toEqual(["name", ".debug_info"]);
    expect(wasmDebugFacts(w)).toMatchObject({ hasNames: true, hasDwarf: true });
    expect(wasmDebugFacts(Buffer.from("not wasm at all"))).toBeNull();
    expect(parseWasmSections(Buffer.concat([makeWasm([]), Buffer.from([0x00, 0xff, 0xff, 0xff, 0xff, 0x0f])]))).toHaveLength(1); // truncated section is ignored
  });

  it("module: DWARF high, names medium, stripped info, no wasm → nothing", async () => {
    await write("a/dwarf.wasm", makeWasm([".debug_info", "name"]));
    expect(await ids(webWasmExposure, path.join(dir, "a"), "web")).toEqual(["web.wasm-exposure.dwarf"]);
    await write("b/names.wasm", makeWasm(["name", "sourceMappingURL"]));
    expect(await ids(webWasmExposure, path.join(dir, "b"), "web")).toEqual(["web.wasm-exposure.names", "web.wasm-exposure.source-map"]);
    await write("c/s.wasm", makeWasm([]));
    expect(await ids(webWasmExposure, path.join(dir, "c"), "web")).toEqual(["web.wasm-exposure.stripped"]);
    await write("d/x.js", "1");
    expect(await webWasmExposure.diagnose(t(path.join(dir, "d"), "web"))).toEqual([]);
  });
});

describe("csp", () => {
  it("extracts from meta tags (either attribute order) and header-style config with inner quotes", () => {
    expect(extractPolicies(`<meta http-equiv="Content-Security-Policy" content="script-src 'self'">`)).toEqual(["script-src 'self'"]);
    expect(extractPolicies(`<meta content="script-src 'self'" http-equiv="Content-Security-Policy">`)).toEqual(["script-src 'self'"]);
    const nginx = `add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-eval'" always;`;
    const p = extractPolicies(nginx);
    expect(evaluatePolicy(p[0]).map((i) => i.id)).toEqual(["unsafe-eval"]);
  });

  it("evaluates script directives, honouring nonces and default-src fallback", () => {
    expect(evaluatePolicy("script-src 'self' 'unsafe-inline'").map((i) => i.id)).toEqual(["unsafe-inline"]);
    expect(evaluatePolicy("script-src 'nonce-abc' 'unsafe-inline'")).toEqual([]); // nonce neutralises unsafe-inline
    expect(evaluatePolicy("default-src *").map((i) => i.id)).toEqual(["wildcard-script-src"]);
    expect(evaluatePolicy("img-src *")).toEqual([]); // no script directive → nothing to say
    expect(evaluatePolicy("script-src 'self'; style-src 'unsafe-inline'")).toEqual([]); // unsafe-inline only matters for scripts
  });

  it("module: missing / weak / ok / no html", async () => {
    await write("m/index.html", "<html></html>");
    expect(await ids(webCspCheck, path.join(dir, "m"), "web")).toEqual(["web.csp-check.missing"]);
    await write("w/index.html", `<meta http-equiv="Content-Security-Policy" content="script-src 'self' 'unsafe-inline'"><html></html>`);
    expect(await ids(webCspCheck, path.join(dir, "w"), "web")).toEqual(["web.csp-check.unsafe-inline"]);
    await write("o/index.html", `<meta http-equiv="Content-Security-Policy" content="script-src 'self'"><html></html>`);
    expect(await ids(webCspCheck, path.join(dir, "o"), "web")).toEqual(["web.csp-check.ok"]);
    await write("h/_headers", "/*\n  Content-Security-Policy: script-src 'self' 'unsafe-eval'\n");
    await write("h/index.html", "<html></html>");
    expect(await ids(webCspCheck, path.join(dir, "h"), "web")).toEqual(["web.csp-check.unsafe-eval"]);
    await write("n/x.js", "1");
    expect(await webCspCheck.diagnose(t(path.join(dir, "n"), "web"))).toEqual([]);
  });
});

describe("TLS pinning", () => {
  it("android: source API counts, but a library class alone in an APK does NOT (no false green)", async () => {
    await write("src/Net.kt", "val p = CertificatePinner.Builder().build()");
    expect(await ids(androidSslPinning, path.join(dir, "src"), "android")).toEqual(["android.ssl-pinning.present"]);
    await write("empty/Main.kt", "fun main() {}");
    expect(await ids(androidSslPinning, path.join(dir, "empty"), "android")).toEqual(["android.ssl-pinning.missing"]);

    // OkHttp is linked, so the class name is in dex strings, but the app never pins.
    const lib = path.join(dir, "lib.apk");
    await fs.writeFile(lib, makeZip([{ name: "classes.dex", data: Buffer.concat([makeDex(["Lokhttp3/CertificatePinner;"]), Buffer.from(" okhttp3/CertificatePinner")]) }]));
    expect(await ids(androidSslPinning, lib, "android")).toEqual(["android.ssl-pinning.missing"]);

    // A real pin literal is evidence of use.
    const pinned = path.join(dir, "pinned.apk");
    await fs.writeFile(pinned, makeZip([{ name: "classes.dex", data: Buffer.from(`host sha256/${"A".repeat(43)}= end`) }]));
    expect(await ids(androidSslPinning, pinned, "android")).toEqual(["android.ssl-pinning.present"]);

    // compiled network_security_config <pin-set> from res/xml
    const nsc = path.join(dir, "nsc.apk");
    await fs.writeFile(nsc, makeZip([{ name: "res/xml/network_security_config.xml", data: Buffer.from("\0\0pin-set\0\0domain-config") }]));
    expect(await ids(androidSslPinning, nsc, "android")).toEqual(["android.ssl-pinning.present"]);
  });

  it("ios: NSPinnedDomains counts; Alamofire's evaluator types in a built IPA do not", async () => {
    await write("s/Net.swift", "let e = PinnedCertificatesTrustEvaluator()");
    expect(await ids(iosSslPinning, path.join(dir, "s"), "ios")).toEqual(["ios.ssl-pinning.present"]);
    const lib = path.join(dir, "lib.ipa");
    await fs.writeFile(lib, makeZip([{ name: "Payload/App.app/App", data: Buffer.from("xx PinnedCertificatesTrustEvaluator xx") }]));
    expect(await ids(iosSslPinning, lib, "ios")).toEqual(["ios.ssl-pinning.missing"]);
    const used = path.join(dir, "used.ipa");
    await fs.writeFile(used, makeZip([{ name: "Payload/App.app/Info.plist", data: Buffer.from("<key>NSPinnedDomains</key>") }]));
    expect(await ids(iosSslPinning, used, "ios")).toEqual(["ios.ssl-pinning.present"]);
  });
});

describe("ios keychain exposure", () => {
  it("reports file:line only and never echoes the code", async () => {
    await write("k/Store.swift", [
      "import Foundation",
      `let q = [kSecAttrAccessible: kSecAttrAccessibleAlways]`,
      `UserDefaults.standard.set("hunter2-secret-value", forKey: "authToken")`,
      `UIPasteboard.general.string = password`,
      "let ok = 1",
    ].join("\n"));
    const f = await iosKeychainExposure.diagnose(t(path.join(dir, "k"), "ios"));
    expect(f.map((x) => x.id).sort()).toEqual([
      "ios.keychain-exposure.accessible-always",
      "ios.keychain-exposure.pasteboard",
      "ios.keychain-exposure.userdefaults-secrets",
    ]);
    const ev = f.flatMap((x) => x.evidence ?? []);
    expect(ev).toContain("Store.swift:2");
    expect(ev).toContain("Store.swift:3");
    expect(JSON.stringify(f)).not.toContain("hunter2");

    await write("clean/A.swift", `UserDefaults.standard.set(true, forKey: "darkMode")`);
    expect(await ids(iosKeychainExposure, path.join(dir, "clean"), "ios")).toEqual(["ios.keychain-exposure.ok"]);
  });
});

describe("presence modules", () => {
  it("emulator + automation detection find indicators and flag absence", async () => {
    await write("e/A.kt", `if (Build.HARDWARE == "goldfish") {}`);
    expect(await ids(androidEmulatorDetection, path.join(dir, "e"), "android")).toEqual(["android.emulator-detection.present"]);
    await write("e2/A.kt", "fun main() {}");
    expect(await ids(androidEmulatorDetection, path.join(dir, "e2"), "android")).toEqual(["android.emulator-detection.missing"]);
    await write("a/x.js", "if (navigator.webdriver) report()");
    expect(await ids(webAutomationDetection, path.join(dir, "a"), "web")).toEqual(["web.automation-detection.present"]);
    await write("a2/x.js", "1");
    expect(await ids(webAutomationDetection, path.join(dir, "a2"), "web")).toEqual(["web.automation-detection.missing"]);
  });
});
