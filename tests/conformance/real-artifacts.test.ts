import { describe, it, expect } from "vitest";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { binaryFacts } from "../../src/formats/binfacts.js";
import { openZipBuffer, detectKind } from "../../src/formats/artifact.js";
import { measureRecoverability, runNm } from "../../src/verify/verify.js";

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
