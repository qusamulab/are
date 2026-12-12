import { describe, it, expect } from "vitest";
import { openZipBuffer, MAX_ARCHIVE_ENTRIES } from "./artifact.js";
import { makeZip } from "../test/builders.js";

describe("archive limits", () => {
  it("reads a normal deflated entry", async () => {
    const zip = openZipBuffer(makeZip([{ name: "a.txt", data: Buffer.from("hello ".repeat(100)), deflate: true }]));
    expect((await zip.read("a.txt"))!.toString()).toContain("hello");
  });

  it("refuses a deflate bomb whose header lies about its size", async () => {
    // 100 MiB of zeros compresses to ~100 KiB; header claims 10 bytes.
    const bomb = Buffer.alloc(100 * 1024 * 1024);
    const zip = openZipBuffer(makeZip([{ name: "bomb.bin", data: bomb, deflate: true, declaredSize: 10 }]));
    expect(await zip.read("bomb.bin")).toBeNull();
  });

  it("stops inflating once the archive-wide budget is spent", async () => {
    const chunk = Buffer.alloc(40 * 1024 * 1024, 1);
    const entries = Array.from({ length: 30 }, (_, i) => ({ name: `c${i}`, data: chunk, deflate: true }));
    const zip = openZipBuffer(makeZip(entries));
    let ok = 0;
    for (const e of zip.entries) if (await zip.readEntry(e)) ok++;
    expect(ok).toBeGreaterThan(0);
    expect(ok).toBeLessThan(30); // 30 x 40 MiB = 1.2 GiB > 1 GiB budget
  }, 60_000);

  it("caps the number of central-directory entries", () => {
    expect(MAX_ARCHIVE_ENTRIES).toBeGreaterThan(50_000); // real APKs must still fit
  });

  it("tolerates garbage without throwing", async () => {
    const zip = openZipBuffer(Buffer.from("PK\x03\x04 not really a zip, truncated"));
    expect(zip.entries).toEqual([]);
    expect(await zip.read("x")).toBeNull();
  });
});
