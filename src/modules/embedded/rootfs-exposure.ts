import { findingKit } from "../../core/finding.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";
import { emitProtect, inspectTarget, loadFirmware, rootfsLabel, rootfsSummary, type FirmwareView } from "../../engine/scan.js";
import type { CarvedFs, FsEntry } from "../../formats/rootfs.js";

/**
 * Embedded — what the extracted root filesystem hands an analyst.
 *
 * `binwalk -e` / `unblob` turn an unencrypted image into a directory tree in
 * seconds. This module does the same carve (SquashFS, CramFS, JFFS2,
 * UBIFS, UBI volumes; every common codec) and inspects the *inventory* the way an attacker's first `find` does:
 * private keys baked into every unit, debugging and tracing tools left in the
 * image, setuid binaries and world-writable files. Content checks (passwords,
 * services, secrets, binary hardening) run on the same carve through
 * `embedded.debug-surface`, `common.secret-leak` and `common.binary-hardening`.
 */

const ID = "embedded.rootfs-exposure";
const THREATS = ["binwalk -e", "unblob", "firmware-mod-kit", "ssh MITM with a shared host key", "gdbserver / strace", "privilege escalation"];
const kit = findingKit(ID, "embedded", THREATS);

/** Paths that hold a private key by convention (host keys, TLS keys). */
const KEY_PATH = /(?:^|\/)(?:ssh_host_[a-z0-9]+_key|dropbear_[a-z0-9]+_host_key|[^/]+\.(?:key|pem|p12|pfx)|id_(?:rsa|ecdsa|ed25519|dsa))$/i;
const PRIVATE_PEM = /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|-----BEGIN OPENSSH PRIVATE KEY-----/;

/** Tools that give an attacker on the device a debugger, tracer or memory access. */
const DEBUG_TOOLS = new Map<string, string>([
  ["gdbserver", "remote debugger"],
  ["gdb", "debugger"],
  ["strace", "syscall tracer"],
  ["ltrace", "library-call tracer"],
  ["frida-server", "Frida instrumentation server"],
  ["tcpdump", "packet capture"],
  ["devmem", "physical memory access"],
  ["devmem2", "physical memory access"],
  ["perf", "profiler"],
  ["valgrind", "instrumentation"],
]);
const BIN_DIR = /^\/(?:usr\/)?(?:local\/)?s?bin\//;

/** Setuid helpers that are normal on a Linux rootfs. */
const EXPECTED_SETUID = new Set(["busybox", "su", "sudo", "passwd", "ping", "mount", "umount"]);

const basename = (p: string) => p.slice(p.lastIndexOf("/") + 1);
const where = (fs: CarvedFs, e: FsEntry) => `${rootfsLabel(fs)}:${e.path}`;

interface Hit {
  fs: CarvedFs;
  entry: FsEntry;
  note?: string;
}

/** Findings for an opened firmware image. Exported for tests. */
export function assessRootfs(view: FirmwareView): Finding[] {
  const summary = rootfsSummary(view);
  if (view.filesystems.length === 0) {
    return [kit.notice("no-rootfs", "No root filesystem found", "No carvable filesystem is visible in the image (an MCU image, an encrypted image, or a format this reader doesn't open).")];
  }
  const readable = view.filesystems.filter((f) => f.entries.length > 0);
  if (readable.length === 0) {
    return [kit.notice("unreadable", "Root filesystem found but not extracted", "A filesystem superblock is visible but its contents couldn't be read here. An attacker with the matching tool still can.", summary)];
  }

  const keys: Hit[] = [];
  const tools: Hit[] = [];
  const setuid: Hit[] = [];
  const writable: Hit[] = [];
  for (const fs of readable) {
    for (const entry of fs.entries) {
      const name = basename(entry.path);
      if (entry.type === "file" && KEY_PATH.test(entry.path) && entry.size > 0) {
        const bytes = entry.read();
        const text = bytes?.toString("latin1") ?? "";
        // A conventional key path counts unless it is plainly a certificate/public key.
        const isPublic = /-----BEGIN (?:CERTIFICATE|PUBLIC KEY)-----/.test(text) && !PRIVATE_PEM.test(text);
        if (!isPublic) keys.push({ fs, entry });
      } else if (entry.type === "file" && entry.size > 0 && entry.size < 64 * 1024) {
        const bytes = entry.read();
        if (bytes && PRIVATE_PEM.test(bytes.toString("latin1"))) keys.push({ fs, entry });
      }
      if ((entry.type === "file" || entry.type === "symlink") && BIN_DIR.test(entry.path) && DEBUG_TOOLS.has(name)) {
        tools.push({ fs, entry, note: DEBUG_TOOLS.get(name) });
      }
      if (entry.type === "file" && entry.mode & 0o6000 && !EXPECTED_SETUID.has(name)) {
        setuid.push({ fs, entry, note: entry.mode & 0o4000 ? "setuid" : "setgid" });
      }
      if ((entry.type === "file" || entry.type === "dir") && entry.mode & 0o002 && !(entry.mode & 0o1000)) {
        writable.push({ fs, entry });
      }
    }
  }

  const findings: Finding[] = [];
  if (keys.length) {
    findings.push(
      kit.make({
        suffix: "baked-in-keys",
        title: `Private keys baked into the rootfs (${keys.length})`,
        severity: "critical",
        description:
          "Private keys (SSH host keys, TLS keys) ship inside the image, so every unit in the field shares them. One extracted update file lets an attacker impersonate any device or decrypt its traffic. (Key material is not echoed here.)",
        evidence: keys.slice(0, 10).map((h) => where(h.fs, h.entry)),
        remediation: "Generate host/TLS keys on first boot or provision them per device at manufacturing (ideally into a secure element); never put them in the build.",
      }),
    );
  }
  if (tools.length) {
    findings.push(
      kit.make({
        suffix: "debug-tools",
        title: `Debugging/tracing tools in the image (${tools.length})`,
        severity: "medium",
        description: "The rootfs carries tools that attach to processes, trace them or read physical memory. Anyone who gets a shell has a ready-made reverse-engineering kit on the device.",
        evidence: tools.slice(0, 12).map((h) => `${where(h.fs, h.entry)} — ${h.note}`),
        remediation: "Drop debug packages from production images (Buildroot/Yocto/OpenWrt package selection, BusyBox applets such as devmem).",
      }),
    );
  }
  if (setuid.length) {
    findings.push(
      kit.make({
        suffix: "setuid",
        title: `Unusual setuid/setgid binaries (${setuid.length})`,
        severity: "low",
        description: "Setuid/setgid programs beyond the usual helpers widen the privilege-escalation surface an attacker probes once they have a foothold.",
        evidence: setuid.slice(0, 12).map((h) => `${where(h.fs, h.entry)} (${h.note}, ${h.entry.mode.toString(8)})`),
        remediation: "Remove the setuid/setgid bit where it isn't required; prefer capabilities for single privileges.",
      }),
    );
  }
  if (writable.length) {
    findings.push(
      kit.make({
        suffix: "world-writable",
        title: `World-writable files or directories (${writable.length})`,
        severity: "low",
        description: "World-writable paths without the sticky bit let any local process replace scripts or configs that more privileged code then trusts.",
        evidence: writable.slice(0, 12).map((h) => `${where(h.fs, h.entry)} (${h.entry.mode.toString(8)})`),
        remediation: "Fix permissions in the image build (e.g. Buildroot device/permission tables, Yocto do_install).",
      }),
    );
  }
  if (findings.length === 0) {
    findings.push(kit.info("ok", "Extracted rootfs has no baked-in keys, debug tools or risky permissions", "The carved filesystem was readable but nothing in its inventory stood out. Its contents are still exposed while the image is unencrypted.", summary));
  } else {
    findings.push(kit.info("extracted", `Extracted ${readable.length} root filesystem(s) from the image`, "These files are what `binwalk -e` gives anyone holding the update image.", summary));
  }
  return findings;
}

const GUIDE = `# Shipping a rootfs that holds no secrets (emitted by ARE)

Assume the rootfs will be extracted: anything in it is public to whoever has an
update file or a flash dump. Encrypting the image (see
\`are protect --module embedded.firmware-encryption\`) raises the bar; the
rootfs should still be safe to read.

- **Keys:** never build SSH host keys, TLS keys or API keys into the image.
  Generate them on first boot (\`dropbearkey -t ed25519\`, \`ssh-keygen -A\`) into a
  per-device writable partition, or provision them at manufacturing into a
  secure element / TPM.
- **Debug tools:** keep gdbserver, strace, ltrace, tcpdump, perf, frida-server
  and BusyBox \`devmem\` out of production package selections; ship them in a
  separate debug image if needed.
- **Permissions:** audit setuid/setgid bits and world-writable paths in your
  build's permission table (Buildroot \`BR2_ROOTFS_DEVICE_TABLE\`, Yocto
  \`do_install\`, OpenWrt package Makefiles).
- **Integrity:** mount the rootfs read-only and verify it (dm-verity, signed
  FIT) so a modified copy doesn't boot.

Re-run \`are diagnose <image> -p embedded\` after the change.
`;

export const embeddedRootfsExposure: DefenseModule = {
  id: ID,
  name: "Firmware root filesystem exposure",
  platform: "embedded",
  description:
    "Carves SquashFS, CramFS, JFFS2 and UBIFS root filesystems, including those in UBI volumes, out of a firmware image and flags baked-in private keys, debug tools, setuid binaries and world-writable paths.",
  threats: THREATS,

  appliesTo: (t: Target) => t.platform === "embedded",

  async diagnose(target: Target): Promise<Finding[]> {
    const t = await inspectTarget(target.path);
    if (!t.exists) return [kit.targetMissing(target.path)];
    if (t.isDirectory) return [kit.needsArtifact("Point ARE at the firmware image (.bin/.img/.trx/.squashfs/.ubi/.jffs2) you ship or put in OTA updates.")];
    if (t.kind !== "firmware") return [kit.notice("not-firmware", "Not a firmware image", `The target is a ${t.kind}, so there is no root filesystem to carve.`)];
    return assessRootfs(await loadFirmware(target.path));
  },

  protect: emitProtect(ID, {
    subdir: ["embedded", "rootfs-exposure"],
    files: { "ROOTFS-EXPOSURE.md": GUIDE },
    summary: "Emitted a checklist for keeping keys, debug tools and risky permissions out of the shipped rootfs.",
    manualSteps: ["Move key generation to first boot or manufacturing, drop debug packages, and re-run diagnose on the built image."],
  }),
};
