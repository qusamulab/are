import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { makeAxml, makeDex, makeElf, makeMacho, makePe, makeZip } from "../test/builders.js";
import { parseAxml, parseTextXml } from "./axml.js";
import { analyzeManifest, exposedComponents } from "./manifest.js";
import { dexClassDescriptors, measureObfuscation, signingSchemes, looksObfuscated } from "./apk.js";
import { openZipBuffer } from "./artifact.js";
import { binaryFacts } from "./binfacts.js";
import { androidManifestExposure } from "../modules/android/manifest-exposure.js";
import { androidSigningScheme } from "../modules/android/signing-scheme.js";
import { androidDexObfuscationCheck } from "../modules/android/dex-obfuscation-check.js";
import { commonBinaryHardening } from "../modules/common/binary-hardening.js";
import { windowsDotnetObfuscationCheck } from "../modules/windows/dotnet-obfuscation-check.js";
import type { Target } from "../core/types.js";

const MANIFEST = makeAxml({
  tag: "manifest",
  attrs: { package: "com.example.app" },
  children: [
    {
      tag: "application",
      attrs: { debuggable: true, allowBackup: true },
      children: [
        {
          tag: "activity",
          attrs: { name: ".Main", exported: true },
          children: [
            {
              tag: "intent-filter",
              children: [
                { tag: "action", attrs: { name: "android.intent.action.MAIN" } },
                { tag: "category", attrs: { name: "android.intent.category.LAUNCHER" } },
              ],
            },
          ],
        },
        { tag: "service", attrs: { name: ".Sync", exported: true } },
        { tag: "receiver", attrs: { name: ".Guarded", exported: true, permission: "x.PERM" } },
        { tag: "activity", attrs: { name: ".Internal", exported: false } },
      ],
    },
  ],
});

describe("AXML + manifest", () => {
  it("parses compiled AXML into facts", () => {
    const facts = analyzeManifest(parseAxml(MANIFEST));
    expect(facts.packageName).toBe("com.example.app");
    expect(facts.debuggable).toBe(true);
    expect(facts.allowBackup).toBe(true);
    expect(facts.components).toHaveLength(4);
    const exposed = exposedComponents(facts).map((c) => c.name);
    // launcher and permission-guarded / non-exported components are excluded
    expect(exposed).toEqual([".Sync"]);
  });

  it("parses text manifests identically", () => {
    const text = `<?xml version="1.0"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.x">
  <!-- comment -->
  <application android:allowBackup="false" android:usesCleartextTraffic="true">
    <activity android:name=".Deep">
      <intent-filter><action android:name="android.intent.action.VIEW"/></intent-filter>
    </activity>
  </application>
</manifest>`;
    const facts = analyzeManifest(parseTextXml(text));
    expect(facts.allowBackup).toBe(false);
    expect(facts.usesCleartextTraffic).toBe(true);
    // implicit export via intent-filter
    expect(exposedComponents(facts).map((c) => c.name)).toEqual([".Deep"]);
  });
});

describe("APK structure", () => {
  it("detects v1/v2/v3 signing schemes", () => {
    const v1only = openZipBuffer(
      makeZip([
        { name: "META-INF/CERT.SF", data: Buffer.from("x") },
        { name: "META-INF/CERT.RSA", data: Buffer.from("x") },
      ]),
    );
    expect(signingSchemes(v1only)).toEqual({ v1: true, v2: false, v3: false, v31: false });

    const v2v3 = openZipBuffer(
      makeZip([{ name: "classes.dex", data: Buffer.from("x") }], {
        signingBlockIds: [0x7109871a, 0xf05368c0],
      }),
    );
    const s = signingSchemes(v2v3);
    expect(s.v2).toBe(true);
    expect(s.v3).toBe(true);
    expect(s.v1).toBe(false);
  });

  it("reads class descriptors from DEX and measures obfuscation", () => {
    const dex = makeDex([
      "Lcom/example/a;",
      "Lcom/example/b;",
      "Lcom/example/c$a;",
      "La/b/c;",
      "Lcom/example/LoginActivity;",
      "Landroidx/core/Foo;",
    ]);
    const ds = dexClassDescriptors(dex);
    expect(ds).toHaveLength(6);
    const m = measureObfuscation(ds);
    expect(m.inScope).toBe(5); // androidx excluded
    expect(m.obfuscated).toBe(4);
    expect(m.coverage).toBeCloseTo(0.8);
    expect(looksObfuscated("Lcom/example/LoginActivity;")).toBe(false);
  });
});

describe("binary facts", () => {
  it("reads ELF hardening", () => {
    const good = binaryFacts(makeElf({ pie: true, nx: true, relro: true, canary: true }))!;
    expect(good).toMatchObject({ format: "elf", arch: "arm64", pie: true, nx: true, canary: true, relro: "partial", stripped: true });
    const bad = binaryFacts(makeElf({ pie: false, nx: false, relro: false, canary: false }))!;
    expect(bad).toMatchObject({ pie: false, nx: false, canary: false, relro: "none" });
  });

  it("reads Mach-O flags, symbols and entitlements", () => {
    const ent = `<plist><dict><key>get-task-allow</key><true/></dict></plist>`;
    const f = binaryFacts(makeMacho({ pie: true, nlocalsym: 12, entitlements: ent }))!;
    expect(f).toMatchObject({ format: "macho", arch: "arm64", pie: true, stripped: false, signed: true });
    expect(f.entitlements).toContain("get-task-allow");
    const g = binaryFacts(makeMacho({ pie: false, nlocalsym: 0 }))!;
    expect(g).toMatchObject({ pie: false, stripped: true, signed: false });
  });

  it("reads PE DllCharacteristics, CLR header and PDB path", () => {
    const f = binaryFacts(makePe({ aslr: true, nx: true, cfg: false, dotnet: true, pdb: "C:\\build\\app\\obj\\Release\\App.pdb" }))!;
    expect(f).toMatchObject({ format: "pe", arch: "x86_64", pie: true, nx: true, cfg: false, dotnet: true });
    expect(f.pdbPath).toContain("App.pdb");
  });
});

describe("v0.2 modules on built artifacts", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), "are-deep-"));
  });
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });
  const t = (p: string, platform: Target["platform"]): Target => ({ path: p, platform, kind: "apk" });

  async function writeApk(opts: { v2?: boolean; obfuscated?: boolean; badLib?: boolean } = {}) {
    const classes = opts.obfuscated
      ? ["La/a;", "La/b;", "La/c;", "Lb/a;", "Lb/b;", "Lcom/x/MainActivity;"]
      : ["Lcom/x/LoginActivity;", "Lcom/x/Api;", "Lcom/x/Crypto;", "Lcom/x/Billing;", "Lcom/x/Store;", "Lcom/x/Util;"];
    const entries = [
      { name: "AndroidManifest.xml", data: MANIFEST },
      { name: "classes.dex", data: makeDex(classes) },
      { name: "META-INF/CERT.SF", data: Buffer.from("x") },
      { name: "META-INF/CERT.RSA", data: Buffer.from("x") },
      { name: "lib/arm64-v8a/libapp.so", data: makeElf({ pie: true, nx: !opts.badLib, relro: true, canary: !opts.badLib }) },
    ];
    const p = path.join(dir, "app.apk");
    await fs.writeFile(p, makeZip(entries, { signingBlockIds: opts.v2 ? [0x7109871a] : [] }));
    return p;
  }

  it("manifest-exposure reads the compiled manifest out of an APK", async () => {
    const f = await androidManifestExposure.diagnose(t(await writeApk(), "android"));
    const ids = f.map((x) => x.id);
    expect(ids).toContain("android.manifest-exposure.debuggable");
    expect(ids).toContain("android.manifest-exposure.allow-backup");
    expect(ids).toContain("android.manifest-exposure.exported-components");
    expect(f.find((x) => x.id.endsWith(".debuggable"))!.severity).toBe("critical");
  });

  it("signing-scheme flags v1-only and accepts v2", async () => {
    expect((await androidSigningScheme.diagnose(t(await writeApk(), "android")))[0].id).toBe("android.signing-scheme.v1-only");
    expect((await androidSigningScheme.diagnose(t(await writeApk({ v2: true }), "android")))[0].id).toBe("android.signing-scheme.ok");
  });

  it("dex-obfuscation-check measures coverage from the APK", async () => {
    const plain = await androidDexObfuscationCheck.diagnose(t(await writeApk(), "android"));
    expect(plain[0].id).toBe("android.dex-obfuscation-check.measured-unobfuscated");
    expect(plain[0].severity).toBe("high");
    const obf = await androidDexObfuscationCheck.diagnose(t(await writeApk({ obfuscated: true }), "android"));
    expect(obf[0].id).toBe("android.dex-obfuscation-check.measured-ok");
  });

  it("binary-hardening inspects .so files inside an APK", async () => {
    const ok = await commonBinaryHardening.diagnose(t(await writeApk(), "android"));
    expect(ok.map((x) => x.id)).not.toContain("common.binary-hardening.no-nx");
    const bad = await commonBinaryHardening.diagnose(t(await writeApk({ badLib: true }), "android"));
    const ids = bad.map((x) => x.id);
    expect(ids).toContain("common.binary-hardening.no-nx");
    expect(ids).toContain("common.binary-hardening.no-canary");
  });

  it("dotnet check reads a built assembly", async () => {
    const p = path.join(dir, "App.exe");
    await fs.writeFile(p, makePe({ aslr: true, nx: true, cfg: true, dotnet: true }));
    const f = await windowsDotnetObfuscationCheck.diagnose({ path: p, platform: "windows", kind: "pe" });
    expect(f[0].id).toBe("windows.dotnet-obfuscation-check.missing");

    const native = path.join(dir, "native.exe");
    await fs.writeFile(native, makePe({ aslr: true, nx: true, cfg: true, dotnet: false }));
    const g = await windowsDotnetObfuscationCheck.diagnose({ path: native, platform: "windows", kind: "pe" });
    expect(g[0].id).toBe("windows.dotnet-obfuscation-check.not-managed");
  });
});
