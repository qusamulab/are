import { describe, it, expect } from "vitest";
import { randomBytes } from "node:crypto";
import { makeSquashfs, type FsTree } from "../test/builders.js";
import { makeJffs2, makeJffs2Nodes, makeUbi, makeUbifs, UBIFS_LEB, UBI_PEB } from "../test/flash-builders.js";
import { rootfsLabel, rootfsSummary } from "../engine/firmware.js";
import { carveFilesystems, decodeFirmware, findEmbedded } from "./firmware.js";
import { readJffs2 } from "./jffs2.js";
import type { CarvedFs } from "./rootfs.js";
import { readUbi } from "./ubi.js";
import { readUbifs } from "./ubifs.js";

const big = Buffer.concat([randomBytes(5000), Buffer.alloc(9000, 0x41)]);
const tree: FsTree = {
  bin: { busybox: { data: big, mode: 0o4755 }, sh: { link: "busybox" } },
  etc: { shadow: "root::0:0:99999:7:::\n", empty: "" },
  var: {},
};

const byPath = (fs: CarvedFs) => new Map(fs.entries.map((e) => [e.path, e]));

function expectTree(fs: CarvedFs): void {
  expect(fs.error).toBeUndefined();
  const files = byPath(fs);
  expect([...files.keys()].sort()).toEqual(["/bin", "/bin/busybox", "/bin/sh", "/etc", "/etc/empty", "/etc/shadow", "/var"]);
  expect(files.get("/bin/busybox")).toMatchObject({ type: "file", mode: 0o4755, size: big.length });
  expect(files.get("/bin/busybox")!.read()!.equals(big)).toBe(true);
  expect(files.get("/bin/sh")).toMatchObject({ type: "symlink", target: "busybox" });
  expect(files.get("/etc/shadow")!.read()!.toString()).toBe("root::0:0:99999:7:::\n");
  expect(files.get("/etc/empty")!.read()!.length).toBe(0);
  expect(files.get("/var")!.type).toBe("dir");
}

describe("jffs2", () => {
  it.each([["little", false], ["big", true]])("reads a %s-endian image", (_name, bigEndian) => {
    const fs = readJffs2(makeJffs2(tree, bigEndian));
    expectTree(fs);
    expect(fs).toMatchObject({ kind: "JFFS2", compression: "zlib" });
  });

  it("replays the log: newest version wins, deletions, renames, truncation, obsolete and corrupt nodes", () => {
    const file = { type: "inode" as const, mode: 0o100644 };
    const image = makeJffs2Nodes([
      { type: "dirent", parent: 1, ino: 2, version: 1, name: "a" },
      { ...file, ino: 2, version: 1, size: 8, data: Buffer.from("AAAAAAAA") },
      { ...file, ino: 2, version: 3, size: 6, offset: 2, data: Buffer.from("cc") }, // out of order, truncates to 6
      { ...file, ino: 2, version: 2, size: 8, offset: 0, data: Buffer.from("BBBB") },
      { ...file, ino: 2, version: 9, size: 3, data: Buffer.from("old"), obsolete: true },
      { type: "dirent", parent: 1, ino: 3, version: 2, name: "gone" },
      { ...file, ino: 3, version: 1, size: 1, data: Buffer.from("x") },
      { type: "dirent", parent: 1, ino: 0, version: 3, name: "gone" },
      { type: "dirent", parent: 1, ino: 4, version: 4, name: "hole" },
      { ...file, ino: 4, version: 1, size: 6, offset: 4, data: Buffer.from("zz") },
      // rtime: literal + repeat count ("abab…" from the previous occurrence)
      { type: "dirent", parent: 1, ino: 5, version: 5, name: "rtime" },
      { ...file, ino: 5, version: 1, size: 6, data: Buffer.from([0x61, 0, 0x62, 0, 0x61, 3]), dsize: 6, codec: 2 },
      { type: "dirent", parent: 1, ino: 6, version: 6, name: "rubin" },
      { ...file, ino: 6, version: 1, size: 6, data: Buffer.from("??"), dsize: 6, codec: 5 },
    ]);
    const files = byPath(readJffs2(image));
    expect([...files.keys()]).toEqual(["/a", "/hole", "/rtime", "/rubin"]);
    expect(files.get("/a")!.read()!.toString()).toBe("BBccAA");
    expect(files.get("/hole")!.read()).toEqual(Buffer.from("\0\0\0\0zz"));
    expect(files.get("/rtime")!.read()!.toString()).toBe("ababab");
    expect(files.get("/rubin")!.read()).toBeNull();
    // Flip a content byte: the file is listed but its content is refused.
    image[image.indexOf("AAAAAAAA")] ^= 1;
    expect(byPath(readJffs2(image)).get("/a")!.read()).toBeNull();
  });

  it("survives a directory cycle", () => {
    const dir = { type: "inode" as const, mode: 0o040755, version: 1 };
    const fs = readJffs2(
      makeJffs2Nodes([
        { type: "dirent", parent: 1, ino: 2, version: 1, name: "d" },
        { ...dir, ino: 2 },
        { type: "dirent", parent: 2, ino: 2, version: 1, name: "self" },
      ]),
    );
    expect(fs.entries.map((e) => e.path)).toEqual(["/d", "/d/self"]);
  });
});

describe("ubifs", () => {
  it("reads the tree the newest master points at", () => {
    const fs = readUbifs(makeUbifs(tree));
    expectTree(fs);
    expect(fs).toMatchObject({ kind: "UBIFS", compression: "zlib" });
  });

  it("says when the journal was not replayed, and reports damage instead of throwing", () => {
    const dirty = readUbifs(makeUbifs(tree, { dirty: true }));
    expect(dirty.entries.length).toBe(7);
    expect(dirty.error).toMatch(/not cleanly unmounted/);

    const broken = makeUbifs(tree);
    broken.fill(0, UBIFS_LEB, 3 * UBIFS_LEB);
    expect(readUbifs(broken)).toMatchObject({ entries: [], error: "no intact master node" });
    expect(readUbifs(makeUbifs(tree).subarray(0, 3 * UBIFS_LEB)).error).toMatch(/^index node at 0x[0-9a-f]+ is damaged$/);
  });
});

describe("ubi", () => {
  it("reassembles volumes from shuffled erase blocks, newest copy first", () => {
    const ubifs = makeUbifs(tree);
    const ubi = readUbi(makeUbi([{ name: "rootfs", data: ubifs }, { name: "cal", data: Buffer.from("calibration"), static: true }]))!;
    expect(ubi.pebSize).toBe(UBI_PEB);
    expect(ubi.volumes.map((v) => [v.id, v.name, v.data.length])).toEqual([[0, "rootfs", ubifs.length], [1, "cal", 11]]);
    expect(ubi.volumes[0].data.equals(ubifs)).toBe(true);
  });

  it("refuses a volume whose block numbers claim more than the flash holds", () => {
    const image = makeUbi([{ name: "v", data: Buffer.alloc(UBIFS_LEB * 40, 1) }]);
    expect(readUbi(image)!.volumes).toHaveLength(1);
    // Keep only logical block 39 (first, as blocks are written in reverse) and the stale block 0.
    const sparse = Buffer.concat([image.subarray(0, UBI_PEB), image.subarray(image.length - UBI_PEB)]);
    expect(readUbi(sparse)!.volumes).toEqual([]);
  });
});

describe("carving flash images", () => {
  it("lists each flash layout once and reads filesystems inside UBI volumes", () => {
    const lead = Buffer.concat([randomBytes(4096), Buffer.from("UBI#nope")]);
    const ubi = makeUbi([
      { name: "rootfs", data: makeSquashfs(tree) },
      { name: "rootfs_data", data: makeUbifs(tree) },
    ]);
    const gap = Buffer.alloc(2 * 1024 * 1024, 0xff);
    const image = Buffer.concat([lead, ubi, gap, makeJffs2(tree, true)]);
    const { offset } = findEmbedded(image)[0];
    expect(offset).toBe(lead.length);
    expect(findEmbedded(image)).toEqual([
      { kind: "UBI", offset },
      { kind: "JFFS2", offset: offset + ubi.length + gap.length },
    ]);
    const carved = carveFilesystems(image);
    expect(carved.map(rootfsLabel)).toEqual([`ubi@0x${offset.toString(16)}/rootfs`, `ubi@0x${offset.toString(16)}/rootfs_data`, expect.stringMatching(/^jffs2@0x/)]);
    expect(carved.map((c) => c.kind)).toEqual(["SquashFS", "UBIFS", "JFFS2"]);
    carved.forEach(expectTree);
    expect(rootfsSummary({ decoded: decodeFirmware(image), embedded: [], filesystems: carved })[0]).toBe(
      `SquashFS @ 0x${offset.toString(16)} in UBI volume "rootfs" (gzip): 3 file(s) extracted`,
    );
  });
});
