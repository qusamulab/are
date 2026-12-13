import path from "node:path";
import { inspectAssembly } from "../../formats/dotnet.js";
import { findMembers, listMembers } from "../../engine/members.js";
import { emitFiles } from "../../engine/scan.js";
import { recommend } from "../../toolbelt/index.js";
import type {
  DefenseModule,
  Finding,
  Platform,
  ProtectOptions,
  ProtectResult,
  Target,
} from "../../core/types.js";

/**
 * Common — Unity exposure.
 *
 * Unity games are among the most reverse-engineered apps there are, and the
 * outcome depends entirely on the scripting backend:
 *  - **Mono**: game code ships as ordinary .NET assemblies (`Assembly-CSharp.dll`)
 *    that dnSpy/ILSpy open as near-source C#.
 *  - **IL2CPP**: code is native, but `global-metadata.dat` holds every type,
 *    method and field name. Il2CppDumper/Il2CppInspector combine it with the
 *    binary to rebuild names and signatures for Ghidra/IDA. Unity's metadata
 *    starts with the magic 0xFAB11BAF; a build that encrypts or alters it
 *    breaks those tools' loaders.
 */

const ID = "common.unity-exposure";
const THREATS = ["dnSpy", "ILSpy", "Il2CppDumper", "Il2CppInspector", "Ghidra", "IDA"];
const NATIVE = new Set<Platform>(["android", "ios", "windows", "macos"]);
/** Little-endian bytes of the IL2CPP metadata magic 0xFAB11BAF. */
const METADATA_MAGIC = Buffer.from([0xaf, 0x1b, 0xb1, 0xfa]);

const GUIDE = `# Unity hardening (emitted by ARE)

## Mono backend
Game code is plain .NET. Prefer **IL2CPP** for release. If you must ship Mono,
obfuscate \`Assembly-CSharp.dll\` (renaming + control-flow + string encryption)
with a Unity-aware obfuscator, and never ship it without one.

## IL2CPP backend
- \`global-metadata.dat\` is the roadmap of your game. Encrypt it at build time
  and decrypt in a patched metadata loader at startup, so stock Il2CppDumper
  fails on the magic/version check. (Keep the key out of plain strings.)
- Apply native obfuscation to the generated C++/\`libil2cpp\`: ${recommend("kagura")}
- Strip symbols (\`Strip Engine Code\`, managed stripping level High) to drop unused
  types from the metadata.

## Android packaging
Encrypt DEX, native libs and assets at rest: ${recommend("fuin")}

## Runtime
- Memory editors (GameGuardian/Cheat Engine) find plain \`int\` HP/currency by
  scanning; mask hot values (see common.value-encryption).
- Keep authoritative game state on the server.
`;

export const commonUnityExposure: DefenseModule = {
  id: ID,
  name: "Unity exposure",
  platform: "common",
  description:
    "Detects Unity builds and checks for plain Mono assemblies and readable IL2CPP global-metadata.dat.",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    return NATIVE.has(target.platform);
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const platform = target.platform;
    const listing = await listMembers(target.path);
    if (!listing) {
      return [{ id: `${ID}.target-missing`, title: "Target path not found", platform, severity: "info", description: `Could not read target at ${target.path}.`, threats: THREATS }];
    }

    const mono = findMembers(listing, /(^|\/)Assembly-CSharp(-firstpass)?\.dll$/i);
    const metadata = findMembers(listing, /(^|\/)global-metadata\.dat$/i);
    const il2cppBinary = findMembers(listing, /(^|\/)(libil2cpp\.so|GameAssembly\.dll|UnityFramework)$/i);

    // Not a Unity target: say nothing (this module is only relevant to Unity).
    if (mono.length === 0 && metadata.length === 0 && il2cppBinary.length === 0) return [];

    const findings: Finding[] = [];

    if (mono.length) {
      const unprotected: string[] = [];
      const protectedBy: string[] = [];
      for (const m of mono) {
        const buf = await m.read();
        if (!buf) continue;
        const a = inspectAssembly(buf);
        if (!a.managed) continue;
        (a.protectors.length ? protectedBy : unprotected).push(a.protectors.length ? `${m.name} (${a.protectors[0]})` : m.name);
      }
      if (unprotected.length) {
        findings.push({
          id: `${ID}.mono-plain`,
          title: "Unity Mono build ships readable .NET assemblies",
          platform,
          severity: "high",
          description:
            "Game scripts are compiled to ordinary .NET assemblies with full metadata and no protector signature. dnSpy/ILSpy decompile them to near-source C#, including every class, method and string — and allow editing and re-saving the assembly.",
          threats: THREATS,
          evidence: unprotected.slice(0, 10),
          remediation:
            "Switch the scripting backend to IL2CPP for release builds; if Mono is required, obfuscate Assembly-CSharp.dll (renaming, control flow, string encryption).",
        });
      }
      if (protectedBy.length) {
        findings.push({
          id: `${ID}.mono-protected`,
          title: "Unity Mono assemblies carry a protector signature",
          platform,
          severity: "info",
          description: "A .NET protector marker was found. Confirm in dnSpy that names and control flow are actually transformed.",
          threats: THREATS,
          evidence: protectedBy.slice(0, 10),
        });
      }
    }

    if (metadata.length) {
      const readable: string[] = [];
      const altered: string[] = [];
      for (const m of metadata) {
        const buf = await m.read();
        if (!buf || buf.length < 4) continue;
        (buf.subarray(0, 4).equals(METADATA_MAGIC) ? readable : altered).push(m.name);
      }
      if (readable.length) {
        findings.push({
          id: `${ID}.il2cpp-metadata-plain`,
          title: "IL2CPP global-metadata.dat is unprotected",
          platform,
          severity: "medium",
          description:
            "global-metadata.dat starts with the stock Unity magic (0xFAB11BAF). Il2CppDumper/Il2CppInspector can load it with the game binary and recover every type, method and field name, turning native disassembly into a readable, annotated listing.",
          threats: THREATS,
          evidence: readable.slice(0, 10),
          remediation:
            "Encrypt global-metadata.dat in the build and decrypt it in a custom metadata loader at startup (and obfuscate the loader). `are protect --module common.unity-exposure` emits a checklist.",
        });
      }
      if (altered.length) {
        findings.push({
          id: `${ID}.il2cpp-metadata-altered`,
          title: "IL2CPP metadata does not match the stock format",
          platform,
          severity: "info",
          description:
            "global-metadata.dat does not begin with Unity's magic, so it is encrypted or modified — stock dump tools will fail on it. (It could also be corrupt; confirm the game still launches.)",
          threats: THREATS,
          evidence: altered.slice(0, 10),
        });
      }
    } else if (il2cppBinary.length && !mono.length) {
      findings.push({
        id: `${ID}.il2cpp-no-metadata`,
        title: "IL2CPP build without a visible global-metadata.dat",
        platform,
        severity: "info",
        description:
          "An IL2CPP binary is present but no global-metadata.dat was found in this target (it may be in assets not included here, or relocated).",
        threats: THREATS,
        evidence: il2cppBinary.map((m) => path.basename(m.name)).slice(0, 5),
      });
    }
    return findings;
  },

  async protect(_target: Target, options: ProtectOptions): Promise<ProtectResult> {
    const written = await emitFiles(options, ["common", "unity-exposure"], { "UNITY-HARDENING.md": GUIDE });
    return {
      moduleId: ID,
      summary: "Emitted a Unity hardening guide (IL2CPP, metadata encryption, native obfuscation, packing).",
      written,
      manualSteps: [
        "Use the IL2CPP scripting backend for release builds.",
        "Encrypt global-metadata.dat and decrypt it in a custom loader.",
      ],
    };
  },
};
