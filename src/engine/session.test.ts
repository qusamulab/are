import { describe, it, expect } from "vitest";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { inspectTarget, loadTargetUnits, memo, withScanSession } from "./scan.js";
import { listMembers } from "./members.js";
import { openZipBuffer, MAX_ARCHIVE_INFLATED_BYTES } from "../formats/artifact.js";
import { makeZip } from "../test/builders.js";
import type { Target } from "../core/types.js";

const tmp = () => fs.mkdtemp(path.join(os.tmpdir(), "are-session-"));
const T = (p: string): Target => ({ path: p, platform: "android", kind: "source-dir" });

describe("scan sessions", () => {
  it("memoises within a session only", async () => {
    let calls = 0;
    const work = () => memo("k", async () => ++calls);
    await withScanSession({}, async () => {
      expect(await Promise.all([work(), work()])).toEqual([1, 1]);
    });
    expect(await work()).toBe(2); // outside: no cache
    await withScanSession({}, async () => expect(await work()).toBe(3)); // a new session starts empty
  });

  it("shares target units and member listings across modules in one run", async () => {
    const d = await tmp();
    await fs.writeFile(path.join(d, "Main.kt"), "fun main() {}");
    await withScanSession({}, async () => {
      expect(await loadTargetUnits(T(d))).toBe(await loadTargetUnits(T(d)));
      expect(await listMembers(d)).toBe(await listMembers(d));
      expect(await inspectTarget(d)).toBe(await inspectTarget(d));
      // Different walk options are a different cache entry.
      expect(await loadTargetUnits(T(d), { extensions: new Set([".kt"]) })).not.toBe(await loadTargetUnits(T(d)));
    });
    expect(await loadTargetUnits(T(d))).not.toBe(await loadTargetUnits(T(d)));
  });

  it("keeps exclusions to its own session, even when sessions overlap", async () => {
    const d = await tmp();
    await fs.writeFile(path.join(d, "a.kt"), "frida");
    await fs.writeFile(path.join(d, "b.kt"), "frida");
    const names = (u: { units: { name: string }[] }) => u.units.map((x) => x.name).sort();
    const [a, b] = await Promise.all([
      withScanSession({ exclude: [path.join(d, "a.kt")] }, () => loadTargetUnits(T(d))),
      withScanSession({ exclude: [path.join(d, "b.kt")] }, () => loadTargetUnits(T(d))),
    ]);
    expect(names(a)).toEqual(["b.kt"]);
    expect(names(b)).toEqual(["a.kt"]);
  });
});

describe("zip budget with shared archives", () => {
  it("re-reading an entry does not spend the archive-wide inflation budget again", async () => {
    const big = Buffer.alloc(8 * 1024 * 1024, 0x41);
    const zip = openZipBuffer(makeZip([{ name: "classes.dex", data: big, deflate: true }]));
    const reads = Math.ceil(MAX_ARCHIVE_INFLATED_BYTES / big.length) + 4;
    for (let i = 0; i < reads; i++) expect((await zip.read("classes.dex"))?.length).toBe(big.length);
  });
});

describe("walk cache keys", () => {
  it("distinguishes predicates with identical source but different closures", async () => {
    const d = await tmp();
    await fs.writeFile(path.join(d, "sdkconfig"), "x");
    await fs.writeFile(path.join(d, "Kconfig"), "y");
    const make = (re: RegExp) => (n: string) => re.test(n);
    const a = make(/^sdkconfig$/);
    const b = make(/^Kconfig$/);
    expect(a.toString()).toBe(b.toString());
    await withScanSession({}, async () => {
      const ua = await loadTargetUnits(T(d), { extensions: new Set(), includeName: a });
      const ub = await loadTargetUnits(T(d), { extensions: new Set(), includeName: b });
      expect(ua.units.map((u) => u.name)).toEqual(["sdkconfig"]);
      expect(ub.units.map((u) => u.name)).toEqual(["Kconfig"]);
    });
  });
});
