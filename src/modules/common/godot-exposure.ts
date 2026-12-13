import { runtimeModule, readCapped, type FindingInput } from "../kit.js";
import { findMembers, readText } from "../../engine/members.js";

/**
 * Common — Godot exposure.
 *
 * A Godot game ships its scenes and scripts in a `.pck` (or appended to the
 * executable, ending in the `GDPC` magic). Unless the directory is encrypted
 * the pck lists every file as a cleartext `res://` path, and scripts exported
 * as text (`.gd`) are readable outright. Binary tokens (`.gdc`) are recovered
 * by gdsdecomp ("Godot RE Tools"). Built-in encryption helps, but the key is
 * compiled into the engine binary, so it raises cost rather than preventing recovery.
 */

const ID = "common.godot-exposure";
const MAGIC = Buffer.from("GDPC");
const RES_PATH = /res:\/\/[\w./@ -]{2,120}\.(?:gd|gdc|gde|cs|tscn|tres|dll)\b/g;

const GUIDE = `# Godot hardening (emitted by ARE)

In **Project > Export**:
1. **Script export mode**: choose *Compressed/Binary tokens* (not *Text*), so \`.gd\` source is not shipped.
2. **Encryption** tab: enable *Encrypt Exported PCK* and *Encrypt Index (File Names)*, and set a
   256-bit key via the \`SCRIPT_AES256_ENCRYPTION_KEY\` environment variable when building
   custom export templates (the key is baked into the engine binary).
3. Build **custom export templates** with the key; stock templates cannot decrypt your pck.
4. For C# (Mono) projects, \`.dll\` assemblies are in the pck: also run a .NET obfuscator
   (see \`are tools -p windows\`).

Reality check: the key lives in the executable, so a determined analyst extracts it
(this is how gdsdecomp handles encrypted games). Keep anti-cheat and entitlement
logic on the server.
`;

export const commonGodotExposure = runtimeModule({
  id: ID,
  name: "Godot exposure",
  description: "Detects Godot .pck packs and flags plaintext GDScript, unencrypted indexes and missing export encryption.",
  threats: ["gdsdecomp (Godot RE Tools)", "pck extractors", "strings"],
  platforms: ["windows", "macos", "android", "ios", "common"],
  guide: { dir: ["common", "godot"], file: "GODOT_HARDENING.md", text: GUIDE, summary: "Emitted a Godot export hardening guide (binary tokens, PCK encryption, custom templates)." },
  async detect(listing) {
    const out: FindingInput[] = [];

    const project = listing.kind === "source-dir" ? findMembers(listing, /(^|\/)project\.godot$/)[0] : undefined;
    if (project) {
      const presets = findMembers(listing, /(^|\/)export_presets\.cfg$/)[0];
      const cfg = presets ? await readText(presets) : "";
      if (!/encrypt_pck\s*=\s*true/.test(cfg)) {
        out.push({ suffix: "no-pck-encryption", title: "Godot export does not encrypt the PCK", severity: "medium", description: presets ? "export_presets.cfg does not set `encrypt_pck=true`." : "No export_presets.cfg was found, so exports use defaults (no encryption).", evidence: [presets?.name ?? project.name], remediation: "Enable PCK + index encryption and use custom export templates (see GODOT_HARDENING.md)." });
      }
      if (/script_export_mode\s*=\s*0/.test(cfg)) {
        out.push({ suffix: "text-scripts", title: "Godot exports GDScript as plain text", severity: "high", description: "`script_export_mode=0` ships .gd source in the pack.", evidence: [presets!.name], remediation: "Use Compressed or Binary tokens." });
      }
    }

    const packs = findMembers(listing, /\.pck$/i);
    const candidates = packs.length ? packs : listing.members.filter((m) => /(\.exe|\.x86_64|\.arm64)$|^[^/.]+$/.test(m.name)).slice(0, 100);
    for (const m of candidates) {
      const buf = await readCapped(m, 1024 * 1024 * 1024);
      if (!buf || !buf.includes(MAGIC)) continue;
      const text = buf.toString("latin1");
      const paths = [...new Set(text.match(RES_PATH) ?? [])];
      const ext = (e: string) => paths.filter((p) => p.endsWith(`.${e}`));
      if (paths.length === 0) {
        out.push({ suffix: "pck-encrypted", title: `Godot pack has an encrypted index: ${m.name}`, severity: "low", description: "No cleartext res:// paths: the file index is encrypted. The key is embedded in the engine binary, so this raises cost rather than preventing recovery.", evidence: [m.name] });
        continue;
      }
      if (ext("gd").length) {
        out.push({ suffix: "gdscript-source", title: `GDScript source is shipped in ${m.name}`, severity: "high", description: "The pack lists .gd files, meaning scripts were exported as text and can be read directly.", evidence: ext("gd").slice(0, 5), remediation: "Export scripts as binary tokens and encrypt the PCK." });
      } else if (ext("gdc").length) {
        out.push({ suffix: "gdscript-bytecode", title: `GDScript tokens are recoverable from ${m.name}`, severity: "medium", description: "Scripts are binary tokens, which gdsdecomp restores to source; the file index is readable.", evidence: ext("gdc").slice(0, 5), remediation: "Encrypt the PCK and its index with custom export templates." });
      }
      if (ext("dll").length || ext("cs").length) {
        out.push({ suffix: "mono-assemblies", title: "Godot C# assemblies are in the pack", severity: "medium", description: "Managed .dll/.cs files decompile with ILSpy/dnSpy unless obfuscated.", evidence: [...ext("dll"), ...ext("cs")].slice(0, 5), remediation: "Run a .NET obfuscator over the assemblies (see `are tools`)." });
      }
      if (!out.some((f) => f.suffix.startsWith("gdscript"))) {
        out.push({ suffix: "pck-readable-index", title: `Godot pack index is readable: ${m.name}`, severity: "low", description: `${paths.length} resource path(s) are listed in cleartext.`, evidence: paths.slice(0, 5), remediation: "Enable index encryption." });
      }
    }
    return out;
  },
});
