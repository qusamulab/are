import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { makeCramfs, makeElf, makeSquashfs, type FsTree } from "../test/builders.js";
import { diagnose, resolveTarget } from "../engine/engine.js";
import { listMembers } from "../engine/members.js";
import { loadFirmware, withScanSession } from "../engine/scan.js";
import { loadTargetUnits } from "../engine/units.js";
import { ModuleRegistry } from "../core/registry.js";
import { BUILTIN_MODULES } from "./index.js";
import { assessDebugSurface, rootfsTexts } from "./embedded/debug-surface.js";
import { assessRootfs, embeddedRootfsExposure } from "./embedded/rootfs-exposure.js";
import type { Target } from "../core/types.js";

/** A plausible router image: bootloader blob, then a SquashFS rootfs. */
const ROOTFS: FsTree = {
  bin: { busybox: { data: makeElf({ pie: false, nx: true, relro: false, canary: false }), mode: 0o755 }, sh: { link: "busybox" } },
  etc: {
    shadow: "root::0:0:99999:7:::\n",
    inittab: "::sysinit:/etc/init.d/rcS\nttyS0::respawn:/bin/sh\n",
    dropbear: { dropbear_rsa_host_key: randomBytes(800) },
    "ssl.pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
    "cloud.conf": `aws_access_key_id = AKIA${"Q".repeat(8)}R7Z2M4N6\n`,
  },
  usr: { bin: { gdbserver: "gdbserver binary", strace: { link: "/bin/busybox" }, "vendor-helper": { data: "x", mode: 0o4755 } } },
  tmp: { "drop.sh": { data: "#!/bin/sh\n", mode: 0o777 } },
};

async function image(fsBytes: Buffer, name = "router.bin"): Promise<string> {
  const d = await mkdtemp(path.join(tmpdir(), "are-rootfs-"));
  const p = path.join(d, name);
  await writeFile(p, Buffer.concat([Buffer.from("U-Boot 2023.04 Hit any key to stop autoboot\0"), randomBytes(8192), fsBytes]));
  return p;
}
const T = (p: string): Target => ({ path: p, platform: "embedded", kind: "firmware" });

describe("embedded.rootfs-exposure", () => {
  it("flags baked-in keys, debug tools, setuid and world-writable paths (not certificates)", async () => {
    const p = await image(makeSquashfs(ROOTFS));
    const findings = await embeddedRootfsExposure.diagnose(T(p));
    const byId = new Map(findings.map((f) => [f.id.replace("embedded.rootfs-exposure.", ""), f]));
    expect([...byId.keys()]).toEqual(["baked-in-keys", "debug-tools", "setuid", "world-writable", "extracted"]);
    expect(byId.get("baked-in-keys")!.evidence).toEqual([expect.stringMatching(/^squashfs@0x[0-9a-f]+:\/etc\/dropbear\/dropbear_rsa_host_key$/)]);
    expect(byId.get("debug-tools")!.evidence!.join()).toMatch(/gdbserver.*strace/);
    expect(byId.get("setuid")!.evidence!.join()).toContain("/usr/bin/vendor-helper");
    expect(byId.get("setuid")!.evidence!.join()).not.toContain("busybox");
    expect(byId.get("world-writable")!.evidence!.join()).toContain("/tmp/drop.sh");
    expect(byId.get("extracted")!.evidence![0]).toMatch(/SquashFS @ 0x[0-9a-f]+ \(gzip\): \d+ file\(s\) extracted/);
  });

  it("works the same on CramFS, and says so when there is nothing to carve", async () => {
    const ids = async (p: string) => (await embeddedRootfsExposure.diagnose(T(p))).map((f) => f.id.replace("embedded.rootfs-exposure.", ""));
    expect(await ids(await image(makeCramfs(ROOTFS)))).toContain("baked-in-keys");
    expect(await ids(await image(Buffer.alloc(0)))).toEqual(["no-rootfs"]);
    expect(await ids(await image(makeSquashfs({ etc: { hostname: "router" } })))).toEqual(["ok"]);
    const unreadable = makeSquashfs(ROOTFS);
    unreadable.writeUInt16LE(42, 20); // a codec this reader doesn't have
    expect(await ids(await image(unreadable))).toEqual(["unreadable"]);
  });

  it("assessRootfs is pure over a firmware view", async () => {
    const view = await loadFirmware(await image(makeSquashfs({ "id_ed25519": "-----BEGIN OPENSSH PRIVATE KEY-----\n" })));
    expect(assessRootfs(view)[0].id).toBe("embedded.rootfs-exposure.baked-in-keys");
  });
});

describe("carved rootfs feeds the other modules", () => {
  it("debug-surface reads compressed /etc files and says where it found them", async () => {
    const view = await loadFirmware(await image(makeSquashfs(ROOTFS)));
    // The raw image alone can't see the accounts: /etc/shadow's content is compressed.
    expect(assessDebugSurface(view.decoded.image).map((f) => f.id)).not.toContain("embedded.debug-surface.empty-password");
    const f = assessDebugSurface(view.decoded.image, rootfsTexts(view));
    expect(f.map((x) => x.id.replace("embedded.debug-surface.", ""))).toEqual(["empty-password", "debug-services", "uboot-console"]);
    expect(f[0].evidence![0]).toMatch(/^user "root" \(squashfs@0x[0-9a-f]+:\/etc\/shadow\)$/);
    expect(f[1].evidence).toContainEqual(expect.stringMatching(/^root shell on console \(squashfs@0x[0-9a-f]+:\/etc\/inittab\)$/));
  });

  it("units and members expose rootfs files to every module", async () => {
    const p = await image(makeSquashfs(ROOTFS));
    await withScanSession({}, async () => {
      const units = await loadTargetUnits(T(p));
      expect(units.units.map((u) => u.name)).toContain(`${units.units[1].name.split(":")[0]}:/etc/shadow`);
      const members = await listMembers(p);
      expect(members!.members.map((m) => m.name.replace(/^squashfs@0x[0-9a-f]+/, ""))).toEqual(
        expect.arrayContaining(["router.bin", ":/bin/busybox", ":/usr/bin/gdbserver"]),
      );
      // One decode + carve per session.
      expect(await loadFirmware(p)).toBe(await loadFirmware(p));
    });
  });

  it("a full diagnose finds secrets, binary-hardening and rootfs issues inside the image", async () => {
    const p = await image(makeSquashfs(ROOTFS));
    const reg = new ModuleRegistry();
    for (const m of BUILTIN_MODULES) reg.register(m);
    const target = await resolveTarget(p, {});
    expect(target).toMatchObject({ platform: "embedded", kind: "firmware" });
    const { report } = await diagnose(reg, target);
    const ids = report.findings.map((f) => f.id);
    expect(ids).toEqual(
      expect.arrayContaining([
        "embedded.rootfs-exposure.baked-in-keys",
        "embedded.debug-surface.empty-password",
        "embedded.firmware-encryption.extractable",
        "common.binary-hardening.no-pie",
      ]),
    );
    const secret = report.findings.find((f) => f.id.startsWith("common.secret-leak.") && f.severity !== "info");
    expect(secret?.evidence?.join()).toContain(":/etc/cloud.conf");
    const extractable = report.findings.find((f) => f.id === "embedded.firmware-encryption.extractable")!;
    expect(extractable.evidence!.join()).toMatch(/file\(s\) extracted/);
    expect(JSON.stringify(report)).not.toContain("R7Z2M4N6"); // secret stays redacted
  });

  it(".squashfs / .cramfs files are firmware targets on their own", async () => {
    const d = await mkdtemp(path.join(tmpdir(), "are-rootfs-"));
    await writeFile(path.join(d, "rootfs.squashfs"), makeSquashfs(ROOTFS));
    expect(await resolveTarget(path.join(d, "rootfs.squashfs"), {})).toMatchObject({ platform: "embedded", kind: "firmware" });
    const ids = (await embeddedRootfsExposure.diagnose(T(path.join(d, "rootfs.squashfs")))).map((f) => f.id);
    expect(ids).toContain("embedded.rootfs-exposure.baked-in-keys");
  });
});
