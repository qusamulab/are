import { describe, it, expect } from "vitest";
import { randomBytes } from "node:crypto";
import { makeCramfs, makeSquashfs, type FsTree } from "../test/builders.js";
import { readCramfs } from "./cramfs.js";
import { carveFilesystems } from "./firmware.js";
import { decompressLz4Block, decompressLzo1x } from "./lzfast.js";
import { decompressLzma2, decompressLzmaAlone, decompressXz, LzmaError } from "./lzma.js";
import { readSquashfs } from "./squashfs.js";

// `printf 'hello hello hello hello\n' | xz -c` and `... | xz -c --format=lzma`
const XZ_HELLO = Buffer.from(
  "fd377a585a000004e6d6b44604c014182101160000000000000000002cf34645e00017000c5d00341949ee8de9560ac121b000006c14ed1b3b68bb91000130188e1bacec1fb6f37d010000000004595a",
  "hex",
);
const LZMA_HELLO = Buffer.from("5d00008000ffffffffffffffff00341949ee8de9560ac1b620b7ffffba340000", "hex");
const HELLO = "hello hello hello hello\n";

const tree: FsTree = {
  bin: { busybox: { data: Buffer.alloc(10_000, 7), mode: 0o4755 }, telnetd: { link: "busybox" } },
  etc: { shadow: "root::0:0:\n", inittab: "::respawn:/bin/sh\n", big: randomBytes(9000) },
  empty: {},
};

describe("lzma / xz", () => {
  it("decodes xz and lzma-alone streams produced by the xz CLI", () => {
    expect(decompressXz(XZ_HELLO).toString()).toBe(HELLO);
    expect(decompressLzmaAlone(LZMA_HELLO).toString()).toBe(HELLO);
  });

  it("decodes LZMA2 uncompressed chunks", () => {
    const chunk = Buffer.concat([Buffer.from([0x01, 0x00, 0x04]), Buffer.from("hello"), Buffer.from([0x00])]);
    expect(decompressLzma2(chunk).toString()).toBe("hello");
  });

  it("rejects garbage, truncation and output over the limit", () => {
    expect(() => decompressXz(Buffer.from("not xz at all"))).toThrow(LzmaError);
    expect(() => decompressXz(XZ_HELLO.subarray(0, 40))).toThrow(LzmaError);
    expect(() => decompressXz(XZ_HELLO, 4)).toThrow(/limit/);
  });
});

describe("lz4 / lzo", () => {
  it("lz4: literals then an overlapping match", () => {
    // 0x34: 3 literals "abc", then an 8-byte match at offset 3; 0x10: one final literal "!"
    const block = Buffer.from([0x34, 0x61, 0x62, 0x63, 0x03, 0x00, 0x10, 0x21]);
    expect(decompressLz4Block(block, 64).toString()).toBe("abcabcabcab!");
    expect(() => decompressLz4Block(Buffer.from([0x10, 0x61, 0x09, 0x00]), 64)).toThrow(/offset/);
  });

  it("lzo1x: literal run, M2 match and end marker", () => {
    // 0x15 (17+4): 4 literals "abcd"; 0x4c: M2 match, len 3, dist 4; 0x11 0x00 0x00: end of stream
    const stream = Buffer.from([0x15, 0x61, 0x62, 0x63, 0x64, 0x4c, 0x00, 0x11, 0x00, 0x00]);
    expect(decompressLzo1x(stream, 64).toString()).toBe("abcdabc");
  });
});

describe("squashfs", () => {
  it("walks dirs, files, symlinks and permissions", () => {
    const fs = readSquashfs(makeSquashfs(tree));
    expect(fs.error).toBeUndefined();
    expect(fs.compression).toBe("gzip");
    const byPath = new Map(fs.entries.map((e) => [e.path, e]));
    expect([...byPath.keys()].sort()).toEqual(["/bin", "/bin/busybox", "/bin/telnetd", "/empty", "/etc", "/etc/big", "/etc/inittab", "/etc/shadow"]);
    expect(byPath.get("/bin/busybox")!.mode).toBe(0o4755);
    expect(byPath.get("/bin/busybox")!.read()!.equals(Buffer.alloc(10_000, 7))).toBe(true);
    expect(byPath.get("/bin/telnetd")).toMatchObject({ type: "symlink", target: "busybox" });
    expect(byPath.get("/etc/shadow")!.read()!.toString()).toBe("root::0:0:\n");
    expect(byPath.get("/etc/big")!.read()!.equals((tree.etc as FsTree).big as Buffer)).toBe(true);
  });

  it("respects limits and reports problems instead of throwing", () => {
    const img = makeSquashfs(tree);
    const few = readSquashfs(img, 0, { maxEntries: 2, maxFileBytes: 100 });
    expect(few.truncated).toBe(true);
    expect(few.entries).toHaveLength(2);
    expect(readSquashfs(img, 0, { maxEntries: 100, maxFileBytes: 100 }).entries.find((e) => e.path === "/bin/busybox")!.read()).toBeNull();
    // The total budget is shared across files: the second 10 KB read no longer fits.
    const budgeted = readSquashfs(img, 0, { maxEntries: 100, maxFileBytes: 1 << 20, maxTotalBytes: 15_000 });
    const get = (p: string) => budgeted.entries.find((e) => e.path === p)!;
    expect(get("/bin/busybox").read()).not.toBeNull();
    expect(get("/etc/big").read()).toBeNull();
    expect(get("/bin/busybox").read()).not.toBeNull(); // cached, not charged twice

    const unknownCodec = Buffer.from(img);
    unknownCodec.writeUInt16LE(42, 20);
    expect(readSquashfs(unknownCodec).error).toMatch(/not supported/);

    const corrupt = Buffer.from(img);
    corrupt.writeBigUInt64LE(BigInt(img.length + 1000), 64); // inode table past the end
    expect(readSquashfs(corrupt).error).toBeTruthy();
    expect(readSquashfs(Buffer.from("sqsh" + "\0".repeat(200))).error).toMatch(/big-endian/);
  });
});

describe("cramfs", () => {
  it("walks dirs, files, symlinks and permissions", () => {
    const fs = readCramfs(makeCramfs(tree));
    expect(fs.error).toBeUndefined();
    const byPath = new Map(fs.entries.map((e) => [e.path, e]));
    expect([...byPath.keys()].sort()).toEqual(["/bin", "/bin/busybox", "/bin/telnetd", "/empty", "/etc", "/etc/big", "/etc/inittab", "/etc/shadow"]);
    expect(byPath.get("/bin/busybox")!.mode).toBe(0o4755);
    expect(byPath.get("/bin/busybox")!.read()!.length).toBe(10_000);
    expect(byPath.get("/bin/telnetd")!.target).toBe("busybox");
    expect(byPath.get("/etc/inittab")!.read()!.toString()).toBe("::respawn:/bin/sh\n");
  });
});

describe("carveFilesystems", () => {
  it("finds both filesystems inside a larger image and ignores stray magics", () => {
    const image = Buffer.concat([
      randomBytes(4096),
      Buffer.from("hsqs-not-a-superblock"),
      Buffer.alloc(1000, 0xff),
      makeSquashfs(tree),
      Buffer.alloc(3000, 0xff),
      makeCramfs({ etc: { passwd: "admin::0:0::/:/bin/sh\n" } }),
    ]);
    const carved = carveFilesystems(image);
    expect(carved.map((c) => c.kind)).toEqual(["SquashFS", "CramFS"]);
    expect(carved.every((c) => !c.error)).toBe(true);
    expect(carved[1].entries.find((e) => e.path === "/etc/passwd")!.read()!.toString()).toContain("admin::0");
  });
});
