import { presenceModule } from "../../engine/scan.js";

/**
 * Embedded — secure (verified) boot.
 *
 * Without a verified boot chain, a patched image (backdoor, removed licence
 * check, disabled lockdown) boots as happily as yours. Looks for the usual
 * markers in a project's configs (Kconfig, sdkconfig, prj.conf, .its) or in an
 * image's strings.
 */

const CONFIG_NAMES = /^(sdkconfig(\..+)?|\.config|.*_defconfig|defconfig|Kconfig.*|prj\.conf)$/;

const GUIDE = `# Verified boot (emitted by ARE)

Sign every stage and verify it with a key the attacker cannot replace
(ROM-anchored public key hash in OTP/eFuse). Pick your stack:

- **MCUboot** (Zephyr/nRF/Mbed): \`CONFIG_BOOTLOADER_MCUBOOT=y\`, sign with
  \`imgtool sign --key root-ec-p256.pem …\`; enable downgrade prevention
  (\`CONFIG_MCUBOOT_DOWNGRADE_PREVENTION\`).
- **ESP-IDF**: \`CONFIG_SECURE_BOOT=y\` + \`CONFIG_SECURE_BOOT_V2_ENABLED=y\`; burn the
  key digest to eFuse and disable ROM download mode in release.
- **STM32**: SBSFU or TF-M with the RSS/ROT key in OTP; set RDP level 2 after.
- **U-Boot / Linux**: signed FIT (\`CONFIG_FIT_SIGNATURE=y\`, \`required = "conf"\`),
  public key embedded in U-Boot's control DTB, dm-verity for the rootfs.

Keep signing keys in an HSM; never in the repo or the image.
`;

export const embeddedSecureBoot = presenceModule({
  id: "embedded.secure-boot",
  name: "Firmware verified boot",
  platform: "embedded",
  description: "Looks for a verified boot chain (MCUboot, ESP-IDF secure boot, TF-M/SBSFU, signed U-Boot FIT) in configs or the image.",
  threats: ["firmware patching", "backdoored update", "downgrade to vulnerable version", "bootloader replacement"],
  indicators: [
    "CONFIG_BOOTLOADER_MCUBOOT",
    "MCUboot",
    "imgtool sign",
    "CONFIG_SECURE_BOOT",
    "SECURE_BOOT_V2",
    "CONFIG_FIT_SIGNATURE",
    "required = \"conf\"",
    "TFM_",
    "SBSFU",
    "dm-verity",
  ],
  extensions: new Set([".conf", ".config", ".its", ".cmake", ".txt", ".h", ".c", ".yml", ".yaml", ".overlay"]),
  includeName: (n) => CONFIG_NAMES.test(n),
  missingSeverity: "high",
  missingTitle: "No verified boot found",
  missingDescription:
    "No secure/verified boot configuration was found. A modified image (backdoor, removed checks, re-enabled debug) will boot just like yours.",
  presentTitle: "Verified boot indicators present",
  presentDescription:
    "A verified boot chain appears to be configured. Confirm the root key is fused (not just in flash), anti-rollback is on, and every stage is covered.",
  nonDirHint: "Point ARE at the firmware project (Kconfig/sdkconfig/prj.conf) or the built image.",
  emit: {
    subdir: ["embedded", "secure-boot"],
    files: { "SECURE-BOOT.md": GUIDE },
    summary: "Emitted verified-boot recipes for MCUboot, ESP-IDF, STM32 and U-Boot FIT.",
    manualSteps: ["Enable verified boot for your stack, fuse the root key hash, and enable anti-rollback."],
  },
});
