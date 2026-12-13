import { findingKit } from "../../core/finding.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";
import { emitProtect, inspectTarget } from "../../engine/scan.js";
import { extractStrings, loadArtifact } from "../../formats/artifact.js";
import { binaryFacts } from "../../formats/binfacts.js";
import { decodeFirmware } from "../../formats/firmware.js";

/**
 * Embedded — debug & service surface left in the image.
 *
 * What an analyst greps for once the image is open: account entries with
 * password hashes (or none at all), debug services (telnetd, gdbserver), an
 * interruptible U-Boot console, unstripped symbols and leaked build-host paths.
 * Evidence is reported without the sensitive values themselves.
 */

const ID = "embedded.debug-surface";
const THREATS = ["UART console", "telnet", "gdbserver", "hashcat / john", "Ghidra", "binwalk"];
const kit = findingKit(ID, "embedded", THREATS);

const ACCOUNT = /(?:^|\n)([a-z_][a-z0-9_-]{0,31}):([^:\n]*):(\d+):(\d+):/g;
const HASH = /^(\$[0-9a-z]{1,2}\$|\$y\$|\$2[aby]\$)\S{8,}$|^[A-Za-z0-9./]{13}$/;
const SERVICES: [string, RegExp][] = [
  ["telnetd", /\b(?:u?telnetd)\b/],
  ["gdbserver", /\bgdbserver\b/],
  ["root shell on console", /::(?:respawn|askfirst):[^\n]*\/bin\/(?:ba)?sh\b|console::respawn:\/bin\/sh/],
  ["tftp server", /\btftpd\b/],
  ["debug HTTP/CGI handler", /\/cgi-bin\/(?:debug|diag|backdoor|shell)\b/i],
];
const AUTOBOOT_PROMPT = /Hit any key to stop autoboot|Press SPACE to abort autoboot|autoboot in \d+ seconds/i;
const AUTOBOOT_LOCKED = /bootdelay=-2\b|bootstopkey|bootstopkeysha256|CONFIG_AUTOBOOT_KEYED|autoboot_keyed/i;
const BUILD_PATH = /(?:\/home\/[\w.-]+\/|\/Users\/[\w.-]+\/|[A-Za-z]:\\Users\\[^\\\s]+\\)[\w./\\-]{3,}/g;

/** Findings from an image's strings and (for ELF) header facts. Exported for tests. */
export function assessDebugSurface(image: Buffer): Finding[] {
  const text = extractStrings(image);
  const findings: Finding[] = [];

  const empty: string[] = [];
  const hashed: string[] = [];
  for (const m of text.matchAll(ACCOUNT)) {
    const [, user, pw] = m;
    if (pw === "") empty.push(user);
    else if (HASH.test(pw)) hashed.push(user);
  }
  if (empty.length) {
    findings.push(
      kit.make({
        suffix: "empty-password",
        title: `Accounts with no password (${[...new Set(empty)].length})`,
        severity: "critical",
        description: "passwd/shadow-style entries with an empty password field: anyone reaching a login (UART, telnet, ssh) gets in.",
        evidence: [...new Set(empty)].slice(0, 10).map((u) => `user "${u}"`),
        remediation: "Lock these accounts (`*` or `!`), or remove local logins from production images.",
      }),
    );
  }
  if (hashed.length) {
    findings.push(
      kit.make({
        suffix: "password-hashes",
        title: `Password hashes in the image (${[...new Set(hashed)].length} account(s))`,
        severity: "high",
        description:
          "Account entries carry password hashes. They are cracked offline; a shared default password then opens every unit in the field. (Hashes are not echoed here.)",
        evidence: [...new Set(hashed)].slice(0, 10).map((u) => `user "${u}" — hash redacted`),
        remediation: "Don't ship fixed credentials: provision per-device secrets at manufacturing, or disable password logins.",
      }),
    );
  }

  const services = SERVICES.filter(([, re]) => re.test(text)).map(([name]) => name);
  if (services.length) {
    findings.push(
      kit.make({
        suffix: "debug-services",
        title: `Debug/maintenance services present (${services.length})`,
        severity: "medium",
        description: "The image contains services that give interactive or debugger access. Left enabled, they are the shortest path from the network or a serial header to code execution.",
        evidence: services,
        remediation: "Strip debug services from production builds (BusyBox config, inittab, init scripts).",
      }),
    );
  }

  if (AUTOBOOT_PROMPT.test(text) && !AUTOBOOT_LOCKED.test(text)) {
    findings.push(
      kit.make({
        suffix: "uboot-console",
        title: "Bootloader console can be interrupted",
        severity: "medium",
        description:
          "The bootloader offers an autoboot interrupt with no key or password. Over UART an attacker stops autoboot, then reads/writes flash and boots a modified kernel or init=/bin/sh.",
        evidence: [AUTOBOOT_PROMPT.exec(text)![0]],
        remediation: "Set bootdelay=-2 or CONFIG_AUTOBOOT_KEYED with a stop-key hash, and disable the console in production.",
      }),
    );
  }

  const elf = binaryFacts(image);
  if (elf?.format === "elf" && elf.stripped === false) {
    findings.push(
      kit.make({
        suffix: "symbols",
        title: "ELF firmware is not stripped",
        severity: "medium",
        description: "The image keeps its symbol table, so Ghidra/IDA name every function and global — the reverse engineering is mostly done for the attacker.",
        evidence: [`ELF ${elf.arch ?? ""}`.trim()],
        remediation: "Flash/ship a stripped binary (`arm-none-eabi-strip`, `objcopy -O binary`); keep the ELF for debugging in-house.",
      }),
    );
  }

  const paths = [...new Set([...text.matchAll(BUILD_PATH)].map((m) => m[0].replace(/(\/home\/|\/Users\/|\\Users\\)[\w.-]+/, "$1<user>")))];
  if (paths.length) {
    findings.push(
      kit.make({
        suffix: "build-paths",
        title: `Build-host paths leaked (${paths.length})`,
        severity: "low",
        description: "Absolute source paths (from assert/__FILE__ or debug info) reveal project layout and file names, a map for the analyst.",
        evidence: paths.slice(0, 10),
        remediation: "Build with -ffile-prefix-map=$(PWD)=. and disable verbose asserts in release.",
      }),
    );
  }

  if (findings.length === 0) {
    findings.push(kit.info("ok", "No debug surface found in readable strings", "No credentials, debug services, open bootloader console, symbols or build paths were visible. Encrypted images hide these from this check too."));
  }
  return findings;
}

const GUIDE = `# Removing debug surface from firmware (emitted by ARE)

- **Accounts:** no shared default passwords. Lock root (\`root:*:\`) or provision a
  unique credential per device at manufacturing; prefer key-only SSH.
- **Services:** remove telnetd, tftpd, gdbserver and debug CGI handlers from the
  production BusyBox/rootfs config; no \`::respawn:/bin/sh\` on the console.
- **Bootloader:** \`bootdelay=-2\` or \`CONFIG_AUTOBOOT_KEYED\` with
  \`CONFIG_AUTOBOOT_STOP_STR_SHA256\`; consider \`CONFIG_SILENT_CONSOLE\`.
- **Symbols & paths:** ship \`objcopy -O binary\`/stripped images and build with
  \`-ffile-prefix-map=$(PWD)=.\`.
- **Hardware:** lock JTAG/SWD and readout (see \`are protect --module embedded.debug-port-lockdown\`).
`;

export const embeddedDebugSurface: DefenseModule = {
  id: ID,
  name: "Firmware debug & service surface",
  platform: "embedded",
  description: "Finds empty/hashed account passwords, debug services, an interruptible bootloader, unstripped ELF symbols and build paths in a firmware image.",
  threats: THREATS,

  appliesTo: (t: Target) => t.platform === "embedded",

  async diagnose(target: Target): Promise<Finding[]> {
    const t = await inspectTarget(target.path);
    if (!t.exists) return [kit.targetMissing(target.path)];
    if (t.isDirectory) return [kit.needsArtifact("Point ARE at the firmware image (.bin/.hex/.uf2/.img or an ELF).")];
    return assessDebugSurface(decodeFirmware(await loadArtifact(target.path)).image);
  },

  protect: emitProtect(ID, {
    subdir: ["embedded", "debug-surface"],
    files: { "DEBUG-SURFACE.md": GUIDE },
    summary: "Emitted a checklist for removing credentials, debug services and console access from production firmware.",
    manualSteps: ["Apply the checklist to your production image config and re-run diagnose on the built image."],
  }),
};
