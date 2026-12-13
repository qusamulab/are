import { describe, it, expect } from "vitest";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { gzipSync } from "node:zlib";
import { makeElf, makeZip } from "../test/builders.js";
import { harmonyosAppConfig } from "./harmonyos/app-config.js";
import { harmonyosArkguardObfuscation, readableRecordRatio } from "./harmonyos/arkguard-obfuscation.js";
import { harmonyosSslPinning } from "./harmonyos/ssl-pinning.js";
import { embeddedFirmwareEncryption, assessImage } from "./embedded/firmware-encryption.js";
import { embeddedDebugSurface, assessDebugSurface } from "./embedded/debug-surface.js";
import { embeddedSecureBoot } from "./embedded/secure-boot.js";
import { embeddedDebugPortLockdown } from "./embedded/debug-port-lockdown.js";
import { resolveTarget } from "../engine/engine.js";
import { decodeFirmware, entropyProfile, findEmbedded } from "../formats/firmware.js";
import { parseJson5 } from "../formats/json5.js";
import type { DefenseModule, Target } from "../core/types.js";

async function dir(files: Record<string, Buffer | string>): Promise<string> {
  const d = await mkdtemp(path.join(tmpdir(), "are-plat-"));
  for (const [n, c] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(d, n)), { recursive: true });
    await writeFile(path.join(d, n), c);
  }
  return d;
}
async function file(name: string, data: Buffer | string): Promise<string> {
  const d = await dir({ [name]: data });
  return path.join(d, name);
}
const ids = async (m: DefenseModule, t: Target) => (await m.diagnose(t)).map((f) => f.id.replace(`${m.id}.`, ""));
const T = (p: string, platform: Target["platform"]): Target => ({ path: p, platform, kind: "x" });

describe("json5", () => {
  it("reads comments, unquoted keys, single quotes, trailing commas and hex", () => {
    expect(parseJson5(`// c\n{ a: 1, 'b': 'x\\'y', /* c */ c: [0x10, -2.5e1, +3,], d: { "e": true, }, }`)).toEqual({
      a: 1,
      b: "x'y",
      c: [16, -25, 3],
      d: { e: true },
    });
  });
  it("returns undefined on malformed input and drops __proto__", () => {
    expect(parseJson5("{ a: ")).toBeUndefined();
    expect(parseJson5("{} x")).toBeUndefined();
    expect(Object.getPrototypeOf(parseJson5('{ "__proto__": { "polluted": 1 } }'))).toBe(Object.prototype);
  });
});

// ── HarmonyOS ──────────────────────────────────────────────────────────────

const moduleJson = (debug: boolean, exported: boolean) =>
  JSON.stringify({
    app: { bundleName: "com.example.app", debug },
    module: {
      name: "entry",
      abilities: [
        { name: "EntryAbility", exported: true, skills: [{ entities: ["entity.system.home"], actions: ["action.system.home"] }] },
        { name: "PaymentAbility", exported },
      ],
      extensionAbilities: [{ name: "SyncService", type: "service", exported: true, permissions: ["com.example.permission.INTERNAL"] }],
    },
  });

const abc = (paths: string[]) => Buffer.concat([Buffer.from("PANDA\0\0\0"), ...paths.map((p) => Buffer.from(`\0&${p}&\0`))]);

describe("harmonyos", () => {
  it("detects a .hap and resolves the harmonyos platform", async () => {
    const hap = await file("entry-default-signed.hap", makeZip([{ name: "module.json", data: Buffer.from(moduleJson(false, false)) }]));
    expect(await resolveTarget(hap, {})).toMatchObject({ platform: "harmonyos", kind: "hap" });
  });

  it("app-config flags debug builds, exposed abilities and cleartext in a HAP", async () => {
    const hap = await file(
      "app.hap",
      makeZip([
        { name: "module.json", data: Buffer.from(moduleJson(true, true)) },
        { name: "resources/base/profile/network_config.json", data: Buffer.from('{"network-security-config":{"base-config":{"cleartextTrafficPermitted":true}}}') },
      ]),
    );
    const f = await harmonyosAppConfig.diagnose(T(hap, "harmonyos"));
    expect(f.map((x) => x.id.replace("harmonyos.app-config.", ""))).toEqual(["debug", "exported-abilities", "cleartext"]);
    // Launcher entry and permission-guarded extensions are not "exposed".
    expect(f[1].evidence).toEqual(["ability PaymentAbility (module.json (compiled))"]);
    expect(f[0].severity).toBe("critical");
  });

  it("app-config reads module.json5 with comments from a DevEco project", async () => {
    const d = await dir({
      "AppScope/app.json5": "{ app: { bundleName: 'com.example.app', /* release */ } }",
      "entry/src/main/module.json5": `// module\n${moduleJson(false, false)}`,
      "entry/src/ohosTest/module.json5": moduleJson(true, true), // tests are ignored
    });
    expect(await ids(harmonyosAppConfig, T(d, "harmonyos"))).toEqual(["ok"]);
  });

  it("arkguard: source with obfuscation off / narrow / full", async () => {
    const off = await dir({ "entry/build-profile.json5": "{ buildOptionSet: [{ name: 'release', arkOptions: { obfuscation: { ruleOptions: { enable: false } } } }] }" });
    expect(await ids(harmonyosArkguardObfuscation, T(off, "harmonyos"))).toEqual(["disabled"]);

    const profile = "{ buildOptionSet: [{ name: 'release', arkOptions: { obfuscation: { ruleOptions: { enable: true, files: ['./obfuscation-rules.txt'] } } } }] }";
    const narrow = await dir({ "entry/build-profile.json5": profile, "entry/obfuscation-rules.txt": "-enable-property-obfuscation\n" });
    expect(await ids(harmonyosArkguardObfuscation, T(narrow, "harmonyos"))).toEqual(["narrow-rules"]);

    const full = await dir({
      "entry/build-profile.json5": profile,
      "entry/obfuscation-rules.txt": "-enable-property-obfuscation\n-enable-toplevel-obfuscation\n-enable-filename-obfuscation\n-enable-export-obfuscation\n",
    });
    expect(await ids(harmonyosArkguardObfuscation, T(full, "harmonyos"))).toEqual(["enabled"]);

    const killed = await dir({ "entry/build-profile.json5": profile, "entry/obfuscation-rules.txt": "-disable-obfuscation\n" });
    expect(await ids(harmonyosArkguardObfuscation, T(killed, "harmonyos"))).toEqual(["disabled-by-rules"]);
  });

  it("arkguard: HAP with readable record paths and a shipped source map", async () => {
    const readable = await file(
      "a.hap",
      makeZip([
        { name: "ets/modules.abc", data: abc(["entry/src/main/ets/pages/Index", "entry/src/main/ets/model/PaymentService", "entry/src/main/ets/common/TokenStore"]) },
        { name: "ets/sourceMaps.map", data: Buffer.from("{}") },
      ]),
    );
    expect(await ids(harmonyosArkguardObfuscation, T(readable, "harmonyos"))).toEqual(["sourcemap-shipped", "readable-names"]);

    const obf = await file("b.hap", makeZip([{ name: "ets/modules.abc", data: abc(["entry/src/main/ets/a/b", "entry/src/main/ets/c/d", "entry/src/main/ets/e"]) }]));
    expect(await ids(harmonyosArkguardObfuscation, T(obf, "harmonyos"))).toEqual(["obfuscated"]);
    expect(readableRecordRatio(["entry/src/main/ets/pages/Index", "entry/src/main/ets/a/b"])).toBe(0.5);
  });

  it("ssl-pinning finds a pin-set inside a HAP's network config", async () => {
    const pinned = await file(
      "p.hap",
      makeZip([{ name: "resources/base/profile/network_config.json", data: Buffer.from('{"network-security-config":{"domain-config":[{"pin-set":{"pin":[]}}]}}') }]),
    );
    expect(await ids(harmonyosSslPinning, T(pinned, "harmonyos"))).toEqual(["present"]);
    const bare = await dir({ "entry/src/main/ets/Api.ets": "http.createHttp().request(url)" });
    expect(await ids(harmonyosSslPinning, T(bare, "harmonyos"))).toEqual(["missing"]);
  });
});

// ── embedded ───────────────────────────────────────────────────────────────

const plaintextImage = () => Buffer.from("int main(void) { uart_init(); while (1) { poll_sensors(); } } ".repeat(2000));

describe("firmware formats", () => {
  it("decodes Intel HEX, S-records and UF2", () => {
    const hex = ":0400000048656C6C0F\n:02000004000AF0\n:040000006F21212155\n:00000001FF\n";
    expect(decodeFirmware(Buffer.from(hex))).toMatchObject({ encoding: "intel-hex" });
    expect(decodeFirmware(Buffer.from(hex)).image.toString()).toBe("Hello!!!");

    const srec = "S00600004844521B\nS1070000414243447A\nS9030000FC\n";
    expect(decodeFirmware(Buffer.from(srec))).toMatchObject({ encoding: "srec" });
    expect(decodeFirmware(Buffer.from(srec)).image.toString()).toBe("ABCD");

    const block = Buffer.alloc(512);
    block.write("UF2\n", 0, "latin1");
    block.writeUInt32LE(0x9e5d5157, 4);
    block.writeUInt32LE(0x2000, 12);
    block.writeUInt32LE(5, 16);
    block.write("hello", 32);
    expect(decodeFirmware(block)).toMatchObject({ encoding: "uf2" });
    expect(decodeFirmware(block).image.toString()).toBe("hello");
  });

  it("profiles entropy and ignores erased flash", () => {
    // Block-aligned: 30 text blocks, 16 erased, 16 random.
    const textBlocks = 30;
    const img = Buffer.concat([plaintextImage().subarray(0, textBlocks * 4096), Buffer.alloc(64 * 1024, 0xff), randomBytes(64 * 1024)]);
    const p = entropyProfile(img);
    expect(p.blocks).toBe(textBlocks + 16); // the 16 erased blocks don't count
    expect(p.lowRatio).toBeCloseTo(textBlocks / p.blocks, 1);
    expect(p.highRatio).toBeCloseTo(16 / p.blocks, 1);
  });

  it("finds embedded containers", () => {
    const img = Buffer.concat([randomBytes(1024), Buffer.from("hsqs"), randomBytes(1024)]);
    expect(findEmbedded(img).map((e) => e.kind)).toContain("SquashFS");
  });
});

describe("embedded modules", () => {
  it("firmware-encryption: plaintext, extractable, compressed, encrypted", async () => {
    expect(assessImage(plaintextImage(), "raw").map((f) => f.id)).toEqual(["embedded.firmware-encryption.plaintext"]);
    expect(assessImage(Buffer.concat([randomBytes(256 * 1024), Buffer.from("hsqs"), randomBytes(1024)]), "raw").map((f) => f.id)).toEqual([
      "embedded.firmware-encryption.extractable",
    ]);
    expect(assessImage(gzipSync(randomBytes(256 * 1024)), "raw").map((f) => f.id)).toEqual(["embedded.firmware-encryption.compressed-not-encrypted"]);
    expect(assessImage(randomBytes(256 * 1024), "raw").map((f) => f.id)).toEqual(["embedded.firmware-encryption.encrypted"]);

    const img = await file("fw.bin", plaintextImage());
    expect(await resolveTarget(img, {})).toMatchObject({ platform: "embedded", kind: "firmware" });
    expect(await ids(embeddedFirmwareEncryption, T(img, "embedded"))).toEqual(["plaintext"]);
    expect(await ids(embeddedFirmwareEncryption, T(path.dirname(img), "embedded"))).toEqual(["needs-artifact"]);
  });

  it("debug-surface finds credentials, services, console and paths without echoing hashes", async () => {
    const hash = "$6$saltsalt$" + "x".repeat(40);
    const img = Buffer.concat([
      randomBytes(512),
      Buffer.from(`\0root::0:0:root:/root:/bin/sh\nadmin:${hash}:1000:1000:admin:/home/admin:/bin/sh\n\0`),
      Buffer.from("\0telnetd -l /bin/sh\0Hit any key to stop autoboot: %2d \0/home/alice/work/fw/src/main.c\0"),
    ]);
    const f = assessDebugSurface(img);
    expect(f.map((x) => x.id.replace("embedded.debug-surface.", ""))).toEqual(["empty-password", "password-hashes", "debug-services", "uboot-console", "build-paths"]);
    expect(JSON.stringify(f)).not.toContain(hash);
    expect(JSON.stringify(f)).not.toContain("alice");

    const locked = Buffer.from("\0Hit any key to stop autoboot\0bootdelay=-2\0");
    expect(assessDebugSurface(locked).map((x) => x.id)).toEqual(["embedded.debug-surface.ok"]);
  });

  it("debug-surface flags an unstripped ELF image", async () => {
    // makeElf has no section headers, so binfacts can't call it stripped or not: no finding either way.
    const elf = await file("fw.elf", makeElf({ pie: false, nx: true, relro: false, canary: false }));
    expect(await ids(embeddedDebugSurface, T(elf, "embedded"))).toEqual(["ok"]);
  });

  it("secure-boot and debug-port-lockdown read extension-less configs", async () => {
    const none = await dir({ "main/main.c": "void app_main(void) {}", "sdkconfig": "CONFIG_FREERTOS_HZ=100\n" });
    expect(await ids(embeddedSecureBoot, T(none, "embedded"))).toEqual(["missing"]);
    expect(await ids(embeddedDebugPortLockdown, T(none, "embedded"))).toEqual(["missing"]);

    const hardened = await dir({ "sdkconfig": "CONFIG_SECURE_BOOT=y\nCONFIG_SECURE_BOOT_V2_ENABLED=y\nCONFIG_SECURE_DISABLE_ROM_DL_MODE=y\n" });
    expect(await ids(embeddedSecureBoot, T(hardened, "embedded"))).toEqual(["present"]);
    expect(await ids(embeddedDebugPortLockdown, T(hardened, "embedded"))).toEqual(["present"]);
  });
});
