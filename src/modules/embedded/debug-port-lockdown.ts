import { presenceModule } from "../../engine/scan.js";

/**
 * Embedded — JTAG/SWD and flash readout lockdown.
 *
 * With an open debug port, an attacker with a $20 probe halts the core, dumps
 * flash (keys included) and patches code — no image needed. Looks for the
 * vendor-specific lockdown in a project's sources/configs or the image.
 */

const CONFIG_NAMES = /^(sdkconfig(\..+)?|\.config|.*_defconfig|defconfig|prj\.conf)$/;

const GUIDE = `# Debug port & readout lockdown (emitted by ARE)

Do this in the **production** programming step, after final test:

| Vendor | Lockdown |
|---|---|
| STM32 | Option bytes RDP Level 1 (readout off) or Level 2 (debug permanently off): \`STM32_Programmer_CLI -c port=SWD -ob RDP=0xCC\` |
| Nordic nRF52/53/91 | \`UICR.APPROTECT\` enabled (\`nrfjprog --rbp ALL\`), and \`CONFIG_NRF_APPROTECT_LOCK=y\` so firmware re-locks it |
| ESP32 | Burn \`DIS_PAD_JTAG\` / \`DIS_USB_JTAG\` eFuses, enable \`CONFIG_SECURE_DISABLE_ROM_DL_MODE\` |
| NXP LPC | Code Read Protection word CRP2/CRP3 |
| Microchip SAM | Security bit (\`SECURITY_BIT\`) / NVM user row |
| Linux SoCs | Fuse JTAG disable / secure JTAG with a challenge key |

Verify on a production unit that a debug probe can no longer halt the core or read flash.
`;

export const embeddedDebugPortLockdown = presenceModule({
  id: "embedded.debug-port-lockdown",
  name: "JTAG/SWD & readout lockdown",
  platform: "embedded",
  description: "Looks for JTAG/SWD disable and flash readout protection (STM32 RDP, nRF APPROTECT, ESP32 eFuses, NXP CRP) in sources, configs or the image.",
  threats: ["JTAG/SWD probe", "OpenOCD", "flash readout", "fault injection on debug unlock"],
  indicators: [
    "OB_RDP_LEVEL_1",
    "OB_RDP_LEVEL_2",
    "FLASH_OB_RDP",
    "RDP=0xBB",
    "RDP=0xCC",
    "APPROTECT",
    "CONFIG_NRF_APPROTECT_LOCK",
    "DIS_PAD_JTAG",
    "DIS_USB_JTAG",
    "SECURE_DISABLE_ROM_DL_MODE",
    "CRP_WORD",
    "CRP2",
    "CRP3",
    "SECURITY_BIT",
    "JTAG_DISABLE",
    "DISABLE_JTAG",
    "SWD_DISABLE",
  ],
  extensions: new Set([".c", ".h", ".conf", ".config", ".cmake", ".txt", ".ld", ".s", ".S", ".py", ".sh", ".yml", ".yaml", ".ini", ".cfg"]),
  includeName: (n) => CONFIG_NAMES.test(n),
  missingSeverity: "high",
  missingTitle: "No debug-port / readout lockdown found",
  missingDescription:
    "Nothing disables JTAG/SWD or enables flash readout protection. Anyone with physical access and a debug probe can dump the firmware and its keys, or patch it in place.",
  presentTitle: "Debug-port lockdown indicators present",
  presentDescription:
    "Readout/debug protection appears to be configured. Confirm it is applied in the production programming step and verified on a shipped unit.",
  nonDirHint: "Point ARE at the firmware project or its production programming scripts.",
  emit: {
    subdir: ["embedded", "debug-port-lockdown"],
    files: { "LOCKDOWN.md": GUIDE },
    summary: "Emitted per-vendor JTAG/SWD and readout lockdown steps (STM32, nRF, ESP32, NXP, Microchip).",
    manualSteps: ["Add the lockdown to the production programming step and verify it on a production unit."],
  },
});
