import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { makeAsar, makeDex, makePe, makeZip } from "../test/builders.js";
import { androidApkPacking } from "./android/apk-packing.js";
import { androidDexObfuscationCheck } from "./android/dex-obfuscation-check.js";
import { androidManifestExposure } from "./android/manifest-exposure.js";
import { androidSigningScheme } from "./android/signing-scheme.js";
import { androidSslPinning } from "./android/ssl-pinning.js";
import { commonElectronExposure } from "./common/electron-exposure.js";
import { kaguraObfuscation } from "./common/kagura-obfuscation.js";
import { commonSecretLeak } from "./common/secret-leak.js";
import { commonUnityExposure } from "./common/unity-exposure.js";
import { iosClassDumpExposure } from "./ios/class-dump-exposure.js";
import { iosSslPinning } from "./ios/ssl-pinning.js";
import { macosCodesignCheck } from "./macos/codesign-check.js";
import { macosSymbolExposure } from "./macos/symbol-exposure.js";
import { webCspCheck } from "./web/csp-check.js";
import { webJsObfuscationCheck } from "./web/js-obfuscation-check.js";
import { windowsDotnetObfuscationCheck } from "./windows/dotnet-obfuscation-check.js";
import type { DefenseModule, Finding, Platform } from "../core/types.js";

/** One case per verdict of the modules that carry their own detection logic (not `presenceModule`). */

let dir: string;
beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), "are-src-"));
});
afterEach(async () => {
  await fs.rm(dir, { recursive: true, force: true });
});

const write = async (rel: string, data: string | Buffer) => {
  const full = path.join(dir, rel);
  await fs.mkdir(path.dirname(full), { recursive: true });
  await fs.writeFile(full, data);
  return full;
};
const run = (m: DefenseModule, p = dir, platform: Platform = m.platform) => m.diagnose({ path: p, platform, kind: "x" });
/** `[suffix, severity]` per finding. */
const verdicts = (m: DefenseModule, fs: Finding[]) => fs.map((f) => [f.id.replace(`${m.id}.`, ""), f.severity]);

describe("macOS source checks", () => {
  it("flags get-task-allow and disabled library validation, one finding per file", async () => {
    await write("App.entitlements", "<key>com.apple.security.get-task-allow</key> <true/><key>com.apple.security.cs.disable-library-validation</key><true/>");
    const found = await run(macosCodesignCheck);
    expect(verdicts(macosCodesignCheck, found)).toEqual([["get-task-allow", "high"], ["library-validation-off", "medium"]]);
    expect(found[0].evidence).toEqual(["App.entitlements"]);
  });
  it("accepts strip settings in an Xcode project", async () => {
    await write("App.xcodeproj/project.pbxproj", "STRIP_INSTALLED_PRODUCT = YES;");
    const found = await run(macosSymbolExposure);
    expect(verdicts(macosSymbolExposure, found)).toEqual([["stripped", "info"]]);
    expect(found[0].evidence).toEqual([path.join("App.xcodeproj", "project.pbxproj")]);
  });
  it("counts each build file once when nothing matches", async () => {
    await write("App.xcodeproj/project.pbxproj", "// nothing");
    await write("Release.xcconfig", "// nothing");
    const found = await run(macosSymbolExposure);
    expect(verdicts(macosSymbolExposure, found)).toEqual([["exposed", "medium"]]);
    expect(found[0].evidence).toEqual(["scanned 2 build/config file(s), 0 matched"]);
  });
});

describe("web JS obfuscation", () => {
  it("separates readable from minified output", async () => {
    await write("app.js", "function hello() {\n  return 1;\n}\n");
    const readable = await run(webJsObfuscationCheck);
    expect(verdicts(webJsObfuscationCheck, readable)).toEqual([["readable", "medium"]]);
    expect(readable[0].evidence).toEqual(["app.js"]);

    await write("app.js", "x=1;".repeat(400));
    const minified = await run(webJsObfuscationCheck);
    expect(verdicts(webJsObfuscationCheck, minified)).toEqual([["minified", "info"]]);
    expect(minified[0]).not.toHaveProperty("evidence", expect.anything());

    await write("vite.config.ts", "export default { build: { minify: true } }");
    expect((await run(webJsObfuscationCheck))[0].evidence).toEqual(["vite.config.ts"]);
  });
});

describe("iOS class-dump surface", () => {
  it("rises from low to medium with the number of ObjC files", async () => {
    await write("A.m", "@interface A : NSObject\n@end\n");
    expect(verdicts(iosClassDumpExposure, await run(iosClassDumpExposure))).toEqual([["exposed", "low"]]);
    for (let i = 0; i < 16; i++) await write(`B${i}.m`, "@implementation B\n@end\n");
    expect(verdicts(iosClassDumpExposure, await run(iosClassDumpExposure))).toEqual([["exposed", "medium"]]);
  });
});

describe("Android build and package checks", () => {
  it("reads minifyEnabled from Gradle files", async () => {
    await write("app/build.gradle", "minifyEnabled false");
    const off = await run(androidDexObfuscationCheck);
    expect(verdicts(androidDexObfuscationCheck, off)).toEqual([["disabled", "high"]]);
    expect(off[0].evidence).toEqual([`minifyEnabled false in: ${path.join("app", "build.gradle")}`]);
    await write("app/build.gradle", "isMinifyEnabled = true");
    expect(verdicts(androidDexObfuscationCheck, await run(androidDexObfuscationCheck))).toEqual([["enabled", "info"]]);
  });
  it("won't measure an APK with too few classes", async () => {
    const apk = await write("a.apk", makeZip([{ name: "classes.dex", data: makeDex(["Lcom/x/Main;"]) }]));
    expect(verdicts(androidDexObfuscationCheck, await run(androidDexObfuscationCheck, apk))).toEqual([["insufficient-classes", "info"]]);
  });
  it("reports unsigned APKs and explains bundles", async () => {
    const apk = await write("a.apk", makeZip([{ name: "classes.dex", data: makeDex(["La;"]) }]));
    expect(verdicts(androidSigningScheme, await run(androidSigningScheme, apk))).toEqual([["unsigned", "high"]]);
    const aab = await write("a.aab", makeZip([{ name: "base/manifest/AndroidManifest.xml", data: Buffer.from("pb") }]));
    expect(verdicts(androidSigningScheme, await run(androidSigningScheme, aab))).toEqual([["aab", "info"]]);
  });
  it("flags cleartext traffic, and passes a hardened manifest", async () => {
    const manifest = (cleartext: boolean) =>
      `<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:allowBackup="false" android:usesCleartextTraffic="${cleartext}"/></manifest>`;
    await write("AndroidManifest.xml", manifest(true));
    const open = await run(androidManifestExposure);
    expect(verdicts(androidManifestExposure, open)).toEqual([["cleartext", "medium"]]);
    expect(open[0].threats).toEqual([...androidManifestExposure.threats, "MITM proxy"]);
    await write("AndroidManifest.xml", manifest(false));
    expect(verdicts(androidManifestExposure, await run(androidManifestExposure))).toEqual([["ok", "info"]]);
  });
  it("recognises a configured packer", async () => {
    await write("pack.gradle", "exec { commandLine 'fuin-pack' }");
    expect(verdicts(androidApkPacking, await run(androidApkPacking))).toEqual([["present", "info"]]);
  });
});

describe("native obfuscator and .NET builds", () => {
  it("recognises Kagura and .NET obfuscators in the build", async () => {
    await write("build.gradle", "-fpass-plugin=Kagura.so");
    expect(verdicts(kaguraObfuscation, await run(kaguraObfuscation, dir, "macos"))).toEqual([["present", "info"]]);
    await write("App.csproj", '<PackageReference Include="Obfuscar" />');
    expect(verdicts(windowsDotnetObfuscationCheck, await run(windowsDotnetObfuscationCheck))).toEqual([["present", "info"]]);
  });
  it("recognises a protector signature in a built assembly", async () => {
    const pe = makePe({ aslr: true, nx: true, cfg: true, dotnet: true });
    const exe = await write("App.exe", Buffer.concat([pe, Buffer.from("\0ConfuserEx v1.0\0")]));
    expect(verdicts(windowsDotnetObfuscationCheck, await run(windowsDotnetObfuscationCheck, exe))).toEqual([["present", "info"]]);
  });
});

describe("packaged runtimes", () => {
  it("Unity: protected Mono assemblies, and IL2CPP without metadata", async () => {
    const pe = makePe({ aslr: true, nx: true, cfg: true, dotnet: true });
    await write("mono/Assembly-CSharp.dll", Buffer.concat([pe, Buffer.from("\0ConfuserEx v1.0\0")]));
    const mono = await run(commonUnityExposure, path.join(dir, "mono"), "windows");
    expect(verdicts(commonUnityExposure, mono)).toEqual([["mono-protected", "info"]]);
    await write("il2cpp/GameAssembly.dll", pe);
    const il2cpp = await run(commonUnityExposure, path.join(dir, "il2cpp"), "windows");
    expect(verdicts(commonUnityExposure, il2cpp)).toEqual([["il2cpp-no-metadata", "info"]]);
    expect(il2cpp[0].platform).toBe("windows");
  });
  it("Electron: an unparsable asar doesn't stop the others", async () => {
    await write("a/resources/app.asar", "not an asar");
    await write("b/resources/app.asar", makeAsar({ "main.js": "1" }));
    expect(verdicts(commonElectronExposure, await run(commonElectronExposure, dir, "macos"))).toEqual([["asar-unreadable", "info"], ["asar-plain", "medium"]]);
  });
});

describe("targets that can't be read", () => {
  it("text-scanning modules say so instead of reporting a gap", async () => {
    const blob = await write("notes.xyz", "just some text, no known format");
    const cases: [DefenseModule, Platform][] = [
      [androidSslPinning, "android"],
      [iosSslPinning, "ios"],
      [webCspCheck, "web"],
      [commonSecretLeak, "android"],
    ];
    for (const [m, platform] of cases) {
      const found = await run(m, blob, platform);
      expect(verdicts(m, found), m.id).toEqual([["unsupported-target", "info"]]);
      expect(found[0].platform).toBe(platform);
    }
  });
});
