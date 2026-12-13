import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  detectKind,
  extractStrings,
  readArtifactUnits,
  platformForKind,
} from "./artifact.js";

/** Build a minimal STORED (uncompressed) ZIP in-memory — no external tools. */
function makeStoredZip(entries: { name: string; data: Buffer }[]): Buffer {
  const chunks: Buffer[] = [];
  const central: Buffer[] = [];
  let offset = 0;
  for (const e of entries) {
    const name = Buffer.from(e.name, "utf8");
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0, 8); // method = stored
    lh.writeUInt32LE(0, 14); // crc (ignored by reader)
    lh.writeUInt32LE(e.data.length, 18);
    lh.writeUInt32LE(e.data.length, 22);
    lh.writeUInt16LE(name.length, 26);
    lh.writeUInt16LE(0, 28);
    const localOffset = offset;
    chunks.push(lh, name, e.data);
    offset += lh.length + name.length + e.data.length;

    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(0, 10); // method
    cd.writeUInt32LE(0, 16); // crc
    cd.writeUInt32LE(e.data.length, 20);
    cd.writeUInt32LE(e.data.length, 24);
    cd.writeUInt16LE(name.length, 28);
    cd.writeUInt32LE(localOffset, 42);
    central.push(cd, name);
  }
  const cdBuf = Buffer.concat(central);
  const cdOffset = offset;
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(cdOffset, 16);
  return Buffer.concat([...chunks, cdBuf, eocd]);
}

describe("extractStrings", () => {
  it("pulls printable ASCII runs over the minimum length", () => {
    const buf = Buffer.from([0x00, 0x01, ...Buffer.from("frida-server"), 0x00, 0x02, ...Buffer.from("ab")]);
    const out = extractStrings(buf);
    expect(out).toContain("frida-server");
    expect(out).not.toContain("ab"); // too short
  });

  it("pulls UTF-16LE runs (PE/.NET metadata style)", () => {
    const utf16 = Buffer.from("IsDebuggerPresent", "utf16le");
    const out = extractStrings(Buffer.concat([Buffer.from([0, 0]), utf16]));
    expect(out).toContain("IsDebuggerPresent");
  });
});

describe("detectKind", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), "are-art-"));
  });
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  const write = async (name: string, bytes: number[]) => {
    const p = path.join(dir, name);
    await fs.writeFile(p, Buffer.from(bytes));
    return p;
  };

  it("detects by extension and magic bytes", async () => {
    expect(await detectKind(dir, true)).toBe("source-dir");
    expect(await detectKind(await write("a.apk", [0x50, 0x4b, 3, 4]), false)).toBe("apk");
    expect(await detectKind(await write("a.ipa", [0x50, 0x4b, 3, 4]), false)).toBe("ipa");
    expect(await detectKind(await write("bin.exe", [0x4d, 0x5a, 0, 0]), false)).toBe("pe");
    expect(await detectKind(await write("lib.so", [0x7f, 0x45, 0x4c, 0x46]), false)).toBe("elf");
    expect(await detectKind(await write("macho", [0xcf, 0xfa, 0xed, 0xfe]), false)).toBe("macho");
    expect(await detectKind(await write("blob", [1, 2, 3, 4]), false)).toBe("unknown");
    // A zip with a non-apk name is detected by magic.
    expect(await detectKind(await write("thing", [0x50, 0x4b, 3, 4]), false)).toBe("zip");
  });
});

describe("readArtifactUnits", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), "are-art-"));
  });
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  it("extracts strings from the relevant members of an APK", async () => {
    const zip = makeStoredZip([
      { name: "classes.dex", data: Buffer.from("dex\n035\0 /data/local/tmp/frida-server here") },
      { name: "lib/arm64-v8a/libapp.so", data: Buffer.from("\x7fELF native libcode") },
      { name: "res/drawable/icon.png", data: Buffer.from("PNGDATA-should-be-ignored") },
      { name: "AndroidManifest.xml", data: Buffer.from("<manifest/>") },
    ]);
    const apkPath = path.join(dir, "app.apk");
    await fs.writeFile(apkPath, zip);

    const units = await readArtifactUnits(apkPath, "apk");
    const names = units.map((u) => u.name);
    expect(names).toContain("classes.dex");
    expect(names).toContain("lib/arm64-v8a/libapp.so");
    expect(names).toContain("AndroidManifest.xml");
    expect(names).not.toContain("res/drawable/icon.png"); // not an interesting member

    const dex = units.find((u) => u.name === "classes.dex")!;
    expect(dex.text).toContain("frida-server");
  });

  it("reads a PE/native binary as a single strings unit", async () => {
    const bin = path.join(dir, "app.exe");
    await fs.writeFile(bin, Buffer.concat([Buffer.from([0x4d, 0x5a]), Buffer.from("IsDebuggerPresent", "utf16le")]));
    const units = await readArtifactUnits(bin, "pe");
    expect(units).toHaveLength(1);
    expect(units[0].text).toContain("IsDebuggerPresent");
  });
});

describe("platformForKind", () => {
  it("maps artifact kinds to platforms", () => {
    expect(platformForKind("apk")).toBe("android");
    expect(platformForKind("ipa")).toBe("ios");
    expect(platformForKind("pe")).toBe("windows");
    expect(platformForKind("macho")).toBe("macos");
    expect(platformForKind("zip")).toBeUndefined();
    expect(platformForKind("source-dir")).toBeUndefined();
  });
});
