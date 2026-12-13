import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { makeElf, makeZip, makePe } from "../test/builders.js";
import { commonGoExposure } from "./common/go-exposure.js";
import { commonRustExposure } from "./common/rust-exposure.js";
import { commonSqliteExposure } from "./common/sqlite-exposure.js";
import { commonHybridExposure } from "./common/hybrid-exposure.js";
import { commonPythonExposure } from "./common/python-exposure.js";
import { commonGodotExposure } from "./common/godot-exposure.js";
import { commonElectronFuses, readFuses } from "./common/electron-fuses.js";
import type { DefenseModule, Target } from "../core/types.js";

async function dir(files: Record<string, Buffer | string>): Promise<string> {
  const d = await mkdtemp(path.join(tmpdir(), "are-rt-"));
  for (const [n, c] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(d, n)), { recursive: true });
    await writeFile(path.join(d, n), c);
  }
  return d;
}
const ids = async (m: DefenseModule, t: Target) => (await m.diagnose(t)).map((f) => f.id.replace(`${m.id}.`, ""));
const T = (p: string, platform: Target["platform"] = "windows"): Target => ({ path: p, platform, kind: "x" });
const elf = () => makeElf({ pie: true, nx: true, relro: true, canary: true });

describe("go-exposure", () => {
  it("flags recoverable names and build paths in a Go binary", async () => {
    const bin = Buffer.concat([elf(), Buffer.from("Go buildinf:\0runtime.gopanic\0main.main main.run main.serve main.handle main.auth\0/Users/dev/proj/cmd/app/main.go\0")]);
    const d = await dir({ app: bin });
    const r = await ids(commonGoExposure, T(d));
    expect(r).toContain("names-recoverable");
    expect(r).toContain("build-path-leak");
  });
  it("source tree without -trimpath/garble is flagged; with flags it is quiet", async () => {
    const bad = await dir({ "go.mod": "module x\n", "Makefile": "build:\n\tgo build ./...\n" });
    expect(await ids(commonGoExposure, T(bad))).toContain("build-flags-missing");
    const good = await dir({ "go.mod": "module x\n", "Makefile": 'build:\n\tgarble build -trimpath -ldflags "-s -w" ./...\n' });
    expect(await ids(commonGoExposure, T(good))).toEqual([]);
  });
});

describe("rust-exposure", () => {
  it("lists leaked crates and home paths", async () => {
    const bin = Buffer.concat([elf(), Buffer.from("rust_panic\0/home/me/app/src/main.rs\0/home/me/.cargo/registry/src/index.crates.io-abc/serde-1.0.200/src/de.rs\0")]);
    const d = await dir({ app: bin });
    const r = await ids(commonRustExposure, T(d));
    expect(r).toEqual(expect.arrayContaining(["rust-binary", "crate-list-leak", "build-path-leak"]));
  });
  it("Cargo release profile checks", async () => {
    const bad = await dir({ "Cargo.toml": "[package]\nname='a'\n" });
    expect(await ids(commonRustExposure, T(bad))).toEqual(expect.arrayContaining(["no-strip", "no-path-remap"]));
    const good = await dir({ "Cargo.toml": '[profile.release]\nstrip = "symbols"\n', ".github/ci.yml": "RUSTFLAGS: --remap-path-prefix=/a=b\n" });
    expect(await ids(commonRustExposure, T(good))).toEqual([]);
  });
});

describe("sqlite-exposure", () => {
  const header = Buffer.from("SQLite format 3\0", "latin1");
  const db = (schema: string) => Buffer.concat([header, Buffer.alloc(100), Buffer.from(schema)]);
  it("high for sensitive plaintext schema, low for benign, none for encrypted", async () => {
    const d = await dir({
      "a.db": db("CREATE TABLE users(id INTEGER, password TEXT)"),
      "b.sqlite": db("CREATE TABLE cities(id INTEGER, name TEXT)"),
      "c.db": Buffer.alloc(4096, 7), // no header: encrypted-looking
    });
    const f = await commonSqliteExposure.diagnose(T(d, "android"));
    expect(f.find((x) => x.id.endsWith("sensitive-schema"))!.evidence).toEqual(["a.db"]);
    expect(f.find((x) => x.id.endsWith("plaintext-db"))!.evidence).toEqual(["b.sqlite"]);
  });
});

describe("hybrid-exposure", () => {
  it("plain RN bundle is high, Hermes bytecode is low, maps flagged", async () => {
    const hermes = Buffer.concat([Buffer.from([0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f]), Buffer.alloc(64)]);
    const plainApk = path.join(await mkdtemp(path.join(tmpdir(), "are-rt-")), "p.apk");
    await writeFile(plainApk, makeZip([{ name: "assets/index.android.bundle", data: Buffer.from("var a=1;function login(){}") }, { name: "assets/index.android.bundle.map", data: Buffer.from("{}") }]));
    const r1 = await ids(commonHybridExposure, T(plainApk, "android"));
    expect(r1).toEqual(expect.arrayContaining(["plain-js-bundle", "sourcemap-shipped"]));
    const hApk = path.join(await mkdtemp(path.join(tmpdir(), "are-rt-")), "h.apk");
    await writeFile(hApk, makeZip([{ name: "assets/index.android.bundle", data: hermes }]));
    expect(await ids(commonHybridExposure, T(hApk, "android"))).toEqual(["hermes-bytecode"]);
  });
});

describe("python-exposure", () => {
  it("PyInstaller exe is high; with PyArmor it drops to low", async () => {
    const cookie = Buffer.from([0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e]);
    const exe = Buffer.concat([makePe({ aslr: true, nx: true, cfg: false, dotnet: false }), cookie, Buffer.from("PYZ-00.pyz")]);
    const a = await dir({ "app.exe": exe });
    const fa = await commonPythonExposure.diagnose(T(a));
    expect(fa.find((f) => f.id.endsWith(".pyinstaller"))!.severity).toBe("high");
    const b = await dir({ "app.exe": Buffer.concat([exe, Buffer.from("pyarmor_runtime")]) });
    expect((await commonPythonExposure.diagnose(T(b))).find((f) => f.id.endsWith("pyinstaller-pyarmor"))!.severity).toBe("low");
  });
});

describe("electron-fuses", () => {
  const sentinel = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";
  const wire = (states: string) => Buffer.concat([makePe({ aslr: true, nx: true, cfg: false, dotnet: false }), Buffer.from(sentinel), Buffer.from([1, states.length]), Buffer.from(states)]);
  it("parses states", () => {
    expect(readFuses(wire("10001110"))!.RunAsNode).toBe("enabled");
    expect(readFuses(Buffer.from("nothing"))).toBeNull();
  });
  it("flags RunAsNode/inspect/asar-integrity defaults, accepts a hardened wire", async () => {
    // order: RunAsNode, CookieEnc, NodeOptions, NodeCliInspect, AsarIntegrity, OnlyAsar, V8Snap, FileProto
    const defaults = await dir({ "app.exe": wire("11110000") });
    const r = await ids(commonElectronFuses, T(defaults));
    expect(r).toEqual(expect.arrayContaining(["run-as-node", "enable-node-cli-inspect-arguments", "enable-embedded-asar-integrity-validation"]));
    const hard = await dir({ "app.exe": wire("01001100") });
    expect(await ids(commonElectronFuses, T(hard))).toEqual(["fuses-hardened"]);
  });
});

describe("godot-exposure", () => {
  const pck = (...paths: string[]) => Buffer.concat([Buffer.from("GDPC"), Buffer.alloc(40), ...paths.map((p) => Buffer.from(p + "\0"))]);
  it("text scripts are high, binary tokens medium, encrypted index low", async () => {
    const text = await dir({ "game.pck": pck("res://player.gd", "res://main.tscn") });
    expect((await commonGodotExposure.diagnose(T(text))).find((f) => f.id.endsWith("gdscript-source"))!.severity).toBe("high");
    const tokens = await dir({ "game.pck": pck("res://player.gdc") });
    expect((await commonGodotExposure.diagnose(T(tokens))).find((f) => f.id.endsWith("gdscript-bytecode"))!.severity).toBe("medium");
    const enc = await dir({ "game.pck": Buffer.concat([Buffer.from("GDPC"), Buffer.alloc(200, 0x9d)]) });
    expect(await ids(commonGodotExposure, T(enc))).toEqual(["pck-encrypted"]);
  });
  it("finds a pack appended to an executable and Mono assemblies; checks export presets", async () => {
    const exe = await dir({ "game.exe": Buffer.concat([makeElf({ pie: true, nx: true, relro: true, canary: true }), pck("res://Game.dll")]) });
    expect(await ids(commonGodotExposure, T(exe))).toEqual(expect.arrayContaining(["mono-assemblies"]));
    const src = await dir({ "project.godot": "config_version=5\n", "export_presets.cfg": "[preset.0.options]\nscript_export_mode=0\n" });
    expect(await ids(commonGodotExposure, T(src))).toEqual(expect.arrayContaining(["no-pck-encryption", "text-scripts"]));
    const ok = await dir({ "project.godot": "x", "export_presets.cfg": "encrypt_pck=true\nscript_export_mode=2\n" });
    expect(await ids(commonGodotExposure, T(ok))).toEqual([]);
  });
});
