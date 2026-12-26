import { findingKit, protectHint } from "../../core/finding.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";
import { emitProtect, inspectTarget, loadFirmware, rootfsSummary } from "../../engine/scan.js";
import { entropyProfile, findEmbedded, type Embedded } from "../../formats/firmware.js";

/**
 * Embedded — firmware image confidentiality.
 *
 * The first thing done to a firmware image is `binwalk -E` (entropy) and
 * `binwalk -e` (carve out filesystems). If the image is plaintext, the whole
 * attack surface — code, configs, keys, web UI — falls out in seconds. This
 * reads the image (raw, Intel HEX, S-record or UF2), profiles per-block
 * entropy and locates well-known containers.
 */

const ID = "embedded.firmware-encryption";
const THREATS = ["binwalk", "unblob", "firmware-mod-kit", "Ghidra", "flash dump (SPI/JTAG)"];
const kit = findingKit(ID, "embedded", THREATS);

/** Containers that hand an analyst a filesystem or a kernel directly. */
const EXTRACTABLE = new Set(["SquashFS", "CramFS", "JFFS2", "UBI", "UBIFS", "uImage", "FIT/device-tree", "Android boot image", "ELF"]);
const COMPRESSED = new Set(["gzip", "xz", "LZMA"]);

const hex = (n: number) => `0x${n.toString(16)}`;
const pct = (r: number) => `${Math.round(r * 100)}%`;
const at = (list: Embedded[]) => list.slice(0, 12).map((e) => `${e.kind} @ ${hex(e.offset)}`);

/**
 * Findings for one decoded image. `carved` lists what extracting its
 * filesystems actually yielded (see `rootfsSummary`), turning "a SquashFS
 * magic is visible" into "N files came out of it". Exported for tests.
 */
export function assessImage(image: Buffer, encoding: string, embedded: Embedded[] = findEmbedded(image), carved: string[] = []): Finding[] {
  const profile = entropyProfile(image);
  const summary = `${encoding} image, ${image.length} B, ${profile.blocks} non-blank block(s), mean ${profile.mean.toFixed(2)} bits/byte, ${pct(profile.lowRatio)} low / ${pct(profile.highRatio)} high entropy`;
  if (profile.blocks === 0) return [kit.notice("blank", "Image is blank", "Every block is erased (0xFF) or zero padding.", [summary])];

  const findings: Finding[] = [];
  if (profile.lowRatio >= 0.2) {
    const most = profile.lowRatio >= 0.5;
    findings.push(
      kit.make({
        suffix: "plaintext",
        title: most ? "Firmware image is mostly plaintext" : `Firmware image is partly plaintext (${pct(profile.lowRatio)})`,
        severity: most ? "high" : "medium",
        description:
          "Large parts of the image have the low entropy of code and data, not of ciphertext. Anyone with the update file — or a flash dump — reads code, strings and configuration directly.",
        evidence: [summary],
        remediation: `Encrypt images at rest and in transit (MCUboot encrypted images, ESP32 flash encryption, STM32 SFI/OTFDEC, encrypted FIT). ${protectHint(ID)}`,
      }),
    );
  }

  const extractable = embedded.filter((e) => EXTRACTABLE.has(e.kind));
  if (extractable.length) {
    findings.push(
      kit.make({
        suffix: "extractable",
        title: `Extractable filesystem/kernel containers (${extractable.length})`,
        severity: "medium",
        description: "Well-known containers sit in the image unencrypted; `binwalk -e` or `unblob` carves them out and mounts them, exposing the full file tree.",
        // A carved filesystem's summary replaces its bare "kind @ offset" line.
        evidence: [...at(extractable).filter((line) => !carved.some((c) => c.startsWith(`${line} (`))), ...carved],
        remediation: "Encrypt the payload (not just sign it) so containers are not visible in the update image.",
      }),
    );
  }

  const compressed = embedded.filter((e) => COMPRESSED.has(e.kind));
  if (findings.length === 0 && compressed.length && profile.highRatio >= 0.5) {
    findings.push(
      kit.make({
        suffix: "compressed-not-encrypted",
        title: "High entropy comes from compression, not encryption",
        severity: "low",
        description: "The image is high-entropy but contains standard compression streams. Decompressing them yields plaintext; entropy alone does not mean confidentiality.",
        evidence: [summary, ...at(compressed)],
        remediation: "Encrypt after compressing.",
      }),
    );
  }

  if (findings.length === 0) {
    findings.push(kit.info("encrypted", "Image looks encrypted", "Nearly all blocks are high-entropy and no known container or compression stream is visible.", [summary]));
  }
  return findings;
}

const GUIDE = `# Firmware confidentiality & integrity (emitted by ARE)

Signing stops modified firmware from *running*; only encryption stops it from
being *read*. Do both, and keep keys out of readable flash.

## MCUboot (Zephyr, nRF Connect, Mbed, …)
\`\`\`
imgtool sign --key root-ec-p256.pem --encrypt enc-ec256-pub.pem \\
  --version 1.2.3 --header-size 0x200 --slot-size 0x60000 zephyr.bin signed-enc.bin
\`\`\`
Enable \`CONFIG_BOOT_ENCRYPT_EC256=y\` (or X25519/RSA) in the bootloader.

## ESP32 (ESP-IDF)
\`\`\`
CONFIG_SECURE_FLASH_ENC_ENABLED=y
CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y
CONFIG_SECURE_BOOT=y
CONFIG_SECURE_BOOT_V2_ENABLED=y
\`\`\`

## STM32
Use Secure Firmware Install (SFI) for factory programming and an SBSFU /
TF-M bootloader with encrypted images; enable OTFDEC where available.

## Linux-class devices (U-Boot FIT)
Sign *and* cipher FIT images (\`cipher = "aes256"\` in the .its, \`CONFIG_FIT_CIPHER=y\`),
keep the key in a secure element or fused OTP, and use an encrypted rootfs (dm-crypt).

Re-run \`are diagnose <image> -p embedded\`: expect high entropy and no visible containers.
`;

export const embeddedFirmwareEncryption: DefenseModule = {
  id: ID,
  name: "Firmware image encryption",
  platform: "embedded",
  description: "Profiles a firmware image's entropy (raw/Intel HEX/S-record/UF2) and finds unencrypted filesystems, kernels and compression streams.",
  threats: THREATS,

  appliesTo: (t: Target) => t.platform === "embedded",

  async diagnose(target: Target): Promise<Finding[]> {
    const t = await inspectTarget(target.path);
    if (!t.exists) return [kit.targetMissing(target.path)];
    if (t.isDirectory) return [kit.needsArtifact("Point ARE at the firmware image (.bin/.hex/.uf2/.img or an ELF) you ship or put in OTA updates.")];
    const view = await loadFirmware(target.path);
    return assessImage(view.decoded.image, view.decoded.encoding, view.embedded, rootfsSummary(view));
  },

  protect: emitProtect(ID, {
    subdir: ["embedded", "firmware-encryption"],
    files: { "FIRMWARE-ENCRYPTION.md": GUIDE },
    summary: "Emitted firmware encryption recipes (MCUboot, ESP-IDF, STM32, U-Boot FIT).",
    manualSteps: ["Enable image encryption in your bootloader and OTA pipeline, then re-run diagnose on the released image."],
  }),
};
