import { runtimeModule, readCapped, isNativeBinary, type FindingInput } from "../kit.js";

/**
 * Common — Electron Fuses (read from the shipped executable).
 *
 * Electron embeds a "fuse wire" after a fixed sentinel: a version byte, a
 * length byte, then one state byte per fuse ('0' disabled, '1' enabled,
 * 'r' removed). `@electron/fuses` flips them post-build. Defaults leave
 * RunAsNode and --inspect on, which hand an attacker a Node REPL / debugger in
 * your signed, entitled app.
 */

const ID = "common.electron-fuses";
const SENTINEL = Buffer.from("dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX");
const FUSES_V1 = [
  "RunAsNode",
  "EnableCookieEncryption",
  "EnableNodeOptionsEnvironmentVariable",
  "EnableNodeCliInspectArguments",
  "EnableEmbeddedAsarIntegrityValidation",
  "OnlyLoadAppFromAsar",
  "LoadBrowserProcessSpecificV8Snapshot",
  "GrantFileProtocolExtraPrivileges",
] as const;
type Fuse = (typeof FUSES_V1)[number];
type State = "enabled" | "disabled" | "removed";

/** Parse the fuse wire of an Electron binary; null if there is no sentinel. */
export function readFuses(buf: Buffer): Partial<Record<Fuse, State>> | null {
  const at = buf.indexOf(SENTINEL);
  if (at === -1) return null;
  const version = buf[at + SENTINEL.length];
  const len = buf[at + SENTINEL.length + 1];
  if (version !== 1 || !len) return null;
  const out: Partial<Record<Fuse, State>> = {};
  for (let i = 0; i < Math.min(len, FUSES_V1.length); i++) {
    const c = buf[at + SENTINEL.length + 2 + i];
    out[FUSES_V1[i]] = c === 0x31 ? "enabled" : c === 0x30 ? "disabled" : "removed";
  }
  return out;
}

const GUIDE = `# Electron Fuses (emitted by ARE)

\`\`\`js
// after packaging, e.g. in an electron-forge/electron-builder afterPack hook
const { flipFuses, FuseVersion, FuseV1Options } = require("@electron/fuses");
await flipFuses(electronBinaryPath, {
  version: FuseVersion.V1,
  [FuseV1Options.RunAsNode]: false,
  [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
  [FuseV1Options.EnableNodeCliInspectArguments]: false,
  [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true,
  [FuseV1Options.OnlyLoadAppFromAsar]: true,
  [FuseV1Options.EnableCookieEncryption]: true,
  [FuseV1Options.GrantFileProtocolExtraPrivileges]: false,
});
\`\`\`
Flip fuses **before** code-signing (macOS) — flipping invalidates the signature.
ARE reads the result back from the shipped binary: re-run \`are diagnose\`.
`;

const WHY: Record<string, { sev: FindingInput["severity"]; title: string; why: string }> = {
  RunAsNode: { sev: "high", title: "RunAsNode fuse is enabled", why: "ELECTRON_RUN_AS_NODE turns your signed binary into a Node interpreter: run arbitrary JS with your app's identity and entitlements." },
  EnableNodeCliInspectArguments: { sev: "medium", title: "--inspect fuse is enabled", why: "Anyone launching the app with --inspect attaches a debugger to the main process." },
  EnableNodeOptionsEnvironmentVariable: { sev: "medium", title: "NODE_OPTIONS fuse is enabled", why: "NODE_OPTIONS can inject --require/--inspect into the main process." },
  EnableEmbeddedAsarIntegrityValidation: { sev: "medium", title: "Embedded ASAR integrity validation is off", why: "A modified app.asar loads without complaint, so patching the app is a file copy." },
  OnlyLoadAppFromAsar: { sev: "low", title: "OnlyLoadAppFromAsar is off", why: "An unpacked `app/` directory next to the asar is loaded in preference, another way to swap code." },
};

export const commonElectronFuses = runtimeModule({
  id: ID,
  name: "Electron Fuses",
  description: "Reads the fuse wire from the Electron executable and flags RunAsNode, --inspect, NODE_OPTIONS and missing ASAR integrity.",
  threats: ["ELECTRON_RUN_AS_NODE", "--inspect", "asar replacement", "REA Electron analysis"],
  platforms: ["windows", "macos", "common"],
  guide: { dir: ["common", "electron-fuses"], file: "ELECTRON_FUSES.md", text: GUIDE, summary: "Emitted an @electron/fuses configuration snippet." },
  async detect(listing) {
    const out: FindingInput[] = [];
    for (const m of listing.members.slice(0, 400)) {
      // The Electron binary is large; only look at plausible executables.
      if (!/(\.exe|Electron Framework|\/MacOS\/[^/]+|^[^/.]+|electron)$/i.test(m.name) || /\.(js|json|asar|png|dll)$/i.test(m.name)) continue;
      const buf = await readCapped(m, 512 * 1024 * 1024);
      if (!buf || !isNativeBinary(buf)) continue;
      const fuses = readFuses(buf);
      if (!fuses) continue;
      let bad = 0;
      for (const [name, info] of Object.entries(WHY)) {
        const state = fuses[name as Fuse];
        const wantOn = name === "EnableEmbeddedAsarIntegrityValidation" || name === "OnlyLoadAppFromAsar";
        if (state === undefined || state === "removed") continue;
        if ((state === "enabled") !== wantOn) {
          bad++;
          out.push({ suffix: name.replace(/([a-z])([A-Z])/g, "$1-$2").toLowerCase(), title: info.title, severity: info.sev, description: info.why, evidence: [`${m.name}: ${name}=${state}`], remediation: "Flip it with @electron/fuses before signing (see ELECTRON_FUSES.md)." });
        }
      }
      if (!bad) out.push({ suffix: "fuses-hardened", title: "Electron fuses are hardened", severity: "info", description: "RunAsNode/--inspect/NODE_OPTIONS are off and ASAR integrity is on.", evidence: [m.name] });
      break; // one Electron binary per app
    }
    return out;
  },
});
