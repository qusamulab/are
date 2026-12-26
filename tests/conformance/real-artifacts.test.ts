import { describe, it, expect } from "vitest";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { binaryFacts } from "../../src/formats/binfacts.js";
import { openZipBuffer, detectKind } from "../../src/formats/artifact.js";
import { runNm } from "../../src/verify/adversary.js";
import { measureRecoverability } from "../../src/verify/verify.js";
import { readSquashfs } from "../../src/formats/squashfs.js";
import { decompressLzmaAlone, decompressXz } from "../../src/formats/lzma.js";
import { carveFilesystems } from "../../src/formats/firmware.js";
import { parsePlist } from "../../src/formats/plist.js";
import { embeddedRootfsExposure } from "../../src/modules/embedded/rootfs-exposure.js";
import { randomBytes } from "node:crypto";
import { symlink } from "node:fs/promises";

/**
 * Conformance against artifacts produced by REAL tools on this machine (the
 * system linker/signer and the `zip` CLI), not our synthetic builders. These
 * catch format assumptions our own fixtures would share with our parsers.
 * Anything unavailable on the host is skipped, never faked.
 */

const have = (cmd: string) => { try { execFileSync("which", [cmd], { stdio: "ignore" }); return true; } catch { return false; } };
const SYSTEM_BINARY = ["/bin/ls", "/usr/bin/true", "/bin/cat"].find(existsSync);

describe.skipIf(!SYSTEM_BINARY)("real native binary", () => {
  it("is recognised with sane hardening facts", async () => {
    const facts = binaryFacts(await readFile(SYSTEM_BINARY!));
    expect(facts).not.toBeNull();
    expect(["elf", "macho"]).toContain(facts!.format);
    expect(facts!.arch).toBeTruthy();
    // Every shipped system binary on a current OS is position-independent with NX.
    expect(facts!.pie).toBe(true);
    expect(facts!.nx).not.toBe(false);
    if (facts!.format === "macho") expect(facts!.signed).toBe(true);
  });

  it("verify measures it as a native binary without crashing", async () => {
    const m = await measureRecoverability({ path: SYSTEM_BINARY!, platform: process.platform === "darwin" ? "macos" : "common", kind: "x" });
    expect(m.binaries?.total).toBe(1);
  });
});

describe.skipIf(!SYSTEM_BINARY || !have("nm"))("real nm adversary", () => {
  it("runs the system nm and returns a count", async () => {
    const r = await runNm(SYSTEM_BINARY!);
    expect(r.status).toBe("ok");
    expect(typeof r.definedSymbols).toBe("number");
  });
});

describe.skipIf(!have("plutil"))("real property lists converted by plutil", () => {
  it("reads the binary and XML forms of a system Info.plist alike", () => {
    const source = "/System/Library/CoreServices/Finder.app/Contents/Info.plist";
    const convert = (form: string) => parsePlist(execFileSync("plutil", ["-convert", form, "-o", "-", source], { maxBuffer: 64 * 1024 * 1024 }));
    const binary = convert("binary1");
    expect(binary).toEqual(convert("xml1"));
    expect(binary).toMatchObject({ CFBundleIdentifier: "com.apple.finder" });
  });
});

describe.skipIf(!have("zip"))("real zip created by the zip CLI", () => {
  it("opens deflated entries, including a large compressible one", async () => {
    const dir = await mkdtemp(path.join(tmpdir(), "are-realzip-"));
    await mkdir(path.join(dir, "assets"), { recursive: true });
    await writeFile(path.join(dir, "assets/a.json"), JSON.stringify({ hello: "world" }));
    await writeFile(path.join(dir, "big.txt"), "abcdefgh".repeat(500_000)); // 4 MB, deflates well
    execFileSync("zip", ["-qr", "app.apk", "assets", "big.txt"], { cwd: dir });
    const apk = path.join(dir, "app.apk");
    expect(await detectKind(apk, false)).toBe("apk");
    const zip = openZipBuffer(await readFile(apk));
    expect(zip.entries.map((e) => e.name).sort()).toEqual(["assets/", "assets/a.json", "big.txt"]);
    expect(JSON.parse((await zip.read("assets/a.json"))!.toString())).toEqual({ hello: "world" });
    expect((await zip.read("big.txt"))!.length).toBe(4_000_000);
    expect(zip.entries.find((e) => e.name === "big.txt")!.method).toBe(8);
  });

  it("verify and secret scanning work on a real zip-built APK", async () => {
    const dir = await mkdtemp(path.join(tmpdir(), "are-realzip-"));
    await mkdir(path.join(dir, "assets"), { recursive: true });
    await writeFile(path.join(dir, "assets/c.json"), JSON.stringify({ api: "https://api.example.test/v1" }));
    execFileSync("zip", ["-qr", "app.apk", "assets"], { cwd: dir });
    const m = await measureRecoverability({ path: path.join(dir, "app.apk"), platform: "android", kind: "apk" });
    expect(m.urls).toBe(1);
  });
});

describe.skipIf(!have("xz"))("real xz CLI output", () => {
  it("decodes .xz (presets 0/6/9e, every check type) and .lzma streams", () => {
    const inputs = [Buffer.alloc(0), Buffer.from("abc".repeat(50_000)), randomBytes(200_000), ...(SYSTEM_BINARY ? [execFileSync("cat", [SYSTEM_BINARY], { maxBuffer: 1 << 28 })] : [])];
    for (const input of inputs) {
      for (const args of [["-0"], ["-6", "--check=crc32"], ["-9e", "--check=sha256"], ["--check=none"]]) {
        expect(decompressXz(execFileSync("xz", ["-c", ...args], { input, maxBuffer: 1 << 28 })).equals(input)).toBe(true);
      }
      expect(decompressLzmaAlone(execFileSync("xz", ["-c", "--format=lzma"], { input, maxBuffer: 1 << 28 })).equals(input)).toBe(true);
    }
  });
});

describe.skipIf(!have("mksquashfs"))("real SquashFS built by mksquashfs", () => {
  const CODECS = ["gzip", "xz", "lzma", "lzo", "lz4", "zstd"];

  async function rootfs(): Promise<{ dir: string; big: Buffer }> {
    const dir = await mkdtemp(path.join(tmpdir(), "are-realsq-"));
    const root = path.join(dir, "root");
    await mkdir(path.join(root, "etc/dropbear"), { recursive: true });
    await mkdir(path.join(root, "usr/bin"), { recursive: true });
    const big = randomBytes(300_000); // several data blocks + a fragment tail
    await writeFile(path.join(root, "big.bin"), big);
    await writeFile(path.join(root, "etc/shadow"), "root::0:0:99999:7:::\n");
    await writeFile(path.join(root, "etc/dropbear/dropbear_rsa_host_key"), randomBytes(800));
    await writeFile(path.join(root, "sparse"), Buffer.concat([Buffer.alloc(400_000), Buffer.from("end")]));
    for (let i = 0; i < 300; i++) await writeFile(path.join(root, `etc/f${i}.conf`), `file ${i}\n`); // fragments + multi-block dirs
    await writeFile(path.join(root, "usr/bin/gdbserver"), "x");
    await symlink("/usr/bin/gdbserver", path.join(root, "gdb"));
    return { dir, big };
  }

  it.each(CODECS)("reads a %s image (files, fragments, sparse blocks, symlinks)", async (codec) => {
    const { dir, big } = await rootfs();
    const out = path.join(dir, "fs.sqfs");
    try {
      execFileSync("mksquashfs", [path.join(dir, "root"), out, "-comp", codec, "-noappend", "-quiet", "-no-progress", "-all-root"], { stdio: "ignore" });
    } catch {
      return; // this mksquashfs build lacks the codec
    }
    const fs = readSquashfs(await readFile(out));
    expect(fs.error).toBeUndefined();
    expect(fs.compression).toBe(codec);
    const get = (p: string) => fs.entries.find((e) => e.path === p);
    expect(get("/big.bin")!.read()!.equals(big)).toBe(true);
    expect(get("/etc/shadow")!.read()!.toString()).toBe("root::0:0:99999:7:::\n");
    expect(get("/etc/f299.conf")!.read()!.toString()).toBe("file 299\n");
    expect(get("/sparse")!.read()!.length).toBe(400_003);
    expect(get("/gdb")).toMatchObject({ type: "symlink", target: "/usr/bin/gdbserver" });
  });

  it("carves it out of a padded image and the rootfs module reports it", async () => {
    const { dir } = await rootfs();
    const sq = path.join(dir, "fs.sqfs");
    execFileSync("mksquashfs", [path.join(dir, "root"), sq, "-comp", "xz", "-noappend", "-quiet", "-no-progress"], { stdio: "ignore" });
    const img = path.join(dir, "firmware.bin");
    await writeFile(img, Buffer.concat([randomBytes(65_536), await readFile(sq), Buffer.alloc(4096, 0xff)]));
    expect(carveFilesystems(await readFile(img)).map((f) => [f.kind, f.offset, f.compression])).toEqual([["SquashFS", 65_536, "xz"]]);
    const ids = (await embeddedRootfsExposure.diagnose({ path: img, platform: "embedded", kind: "firmware" })).map((f) => f.id);
    expect(ids).toEqual(expect.arrayContaining(["embedded.rootfs-exposure.baked-in-keys", "embedded.rootfs-exposure.debug-tools"]));
  });
});
