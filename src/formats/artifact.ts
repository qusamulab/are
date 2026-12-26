import { promises as fs } from "node:fs";
import path from "node:path";
import type { Platform } from "../core/types.js";
import { decodeFirmware } from "./firmware.js";
import { isHexFirmwareText, isPacketCapture, sniffFirmwareHeader, sniffNative } from "./magic.js";
import { extractStrings, looksTextual } from "./strings.js";
import { loadArtifact, openZipBuffer, MAX_ENTRY_BYTES } from "./zip.js";

/**
 * Artifact reader — lets ARE inspect *packaged* artifacts (APK/AAB/IPA/HAP, PE,
 * Mach-O, ELF, firmware images) without a source tree, mirroring how REA points
 * its engines at an unknown binary. We deliberately avoid heavy decompilation:
 * for defensive triage, extracting printable strings from the relevant members
 * (DEX, .so, .abc, executables, Info.plist, manifests) is enough to tell whether
 * a given class of client-side defense is present.
 *
 * The ZIP reader and string extractor live in `zip.ts` / `strings.ts`; they
 * are re-exported here for existing importers.
 */

export { extractStrings, looksTextual } from "./strings.js";
export {
  loadArtifact,
  openZip,
  openZipBuffer,
  MAX_ARCHIVE_ENTRIES,
  MAX_ARCHIVE_INFLATED_BYTES,
  type ZipArchive,
  type ZipEntry,
} from "./zip.js";

export type ArtifactKind =
  | "source-dir"
  | "apk" // also .aab (zip of dex/so)
  | "ipa" // zip of a .app bundle
  | "hap" // HarmonyOS .hap/.hsp (zip of .abc/.so/module.json)
  | "zip"
  | "pe" // Windows .exe/.dll
  | "macho" // macOS/iOS native binary
  | "elf" // Android/Linux native binary
  | "firmware" // raw/embedded image (.bin/.img/.hex/.uf2, uImage, SquashFS…)
  | "capture" // pcap / pcapng
  | "unknown";

/** Zip-family kinds: their members are listed and read individually. */
export function isZipKind(kind: string): kind is "apk" | "ipa" | "hap" | "zip" {
  return kind === "apk" || kind === "ipa" || kind === "hap" || kind === "zip";
}

/** Single-file native binaries. */
export function isNativeKind(kind: string): kind is "pe" | "macho" | "elf" {
  return kind === "pe" || kind === "macho" || kind === "elf";
}

/** A "virtual file": a named unit of text to scan (a source file or an artifact member). */
export interface ScanUnit {
  name: string;
  text: string;
}

/** Bundled app resources where configs, JS bundles and embedded secrets live. */
const RESOURCE_MEMBER = /^((?:[^/]+\/)?(?:assets|res\/raw)|www|resources\/rawfile|Payload\/[^/]+\.app)\/.+\.(json|js|mjs|txt|xml|plist|properties|ya?ml|env|cfg|conf|ini|html)$|(^|\/)\.env(\.|$)/i;
const MAX_RESOURCE_BYTES = 8 * 1024 * 1024;

const EXT_KIND: Record<string, ArtifactKind> = {
  ".apk": "apk",
  ".aab": "apk",
  ".ipa": "ipa",
  ".hap": "hap",
  ".hsp": "hap",
  ".zip": "zip",
  ".pcap": "capture",
  ".pcapng": "capture",
  ".cap": "capture",
  ".hex": "firmware",
  ".ihex": "firmware",
  ".uf2": "firmware",
  ".dfu": "firmware",
  ".srec": "firmware",
  ".s19": "firmware",
  ".fw": "firmware",
  ".img": "firmware",
  ".bin": "firmware",
  ".rom": "firmware",
  ".trx": "firmware",
  ".squashfs": "firmware",
  ".sqfs": "firmware",
  ".cramfs": "firmware",
  ".jffs2": "firmware",
  ".ubi": "firmware",
  ".ubifs": "firmware",
};

/** Members worth extracting strings from, by kind. */
const INTERESTING = {
  apk: (name: string) =>
    /\.(dex)$/i.test(name) ||
    /(^|\/)lib\/.*\.so$/i.test(name) ||
    // At the root of an APK; under each module ("base/…") of an app bundle.
    /^(?:AndroidManifest\.xml|[^/]+\/manifest\/AndroidManifest\.xml)$/.test(name) ||
    /^(?:[^/]+\/)?res\/xml\/.+\.xml$/i.test(name) || // network_security_config etc.
    /^(?:resources\.arsc|[^/]+\/resources\.pb)$/.test(name) ||
    /^META-INF\/.*\.(RSA|DSA|EC|SF|MF)$/i.test(name),
  ipa: (name: string) =>
    /Payload\/[^/]+\.app\/[^/]+$/i.test(name) || // main binary (no extension)
    /\.(dylib)$/i.test(name) ||
    /\.framework\/[^/.]+$/i.test(name) || // framework binaries
    /Info\.plist$/i.test(name) ||
    /embedded\.mobileprovision$/i.test(name) ||
    /\.entitlements$/i.test(name),
  hap: (name: string) =>
    /\.abc$/i.test(name) || // Ark bytecode (ArkTS/JS compiled)
    /(^|\/)libs\/.*\.so$/i.test(name) ||
    /^(module|config|pack)\.(json|info)$/i.test(name) ||
    /^resources\/base\/profile\/[^/]+\.json$/i.test(name) || // network_config.json etc.
    name === "resources.index",
  zip: (_name: string) => true,
} as const;

/** Detect an artifact's kind from its extension and magic bytes. */
export async function detectKind(targetPath: string, isDirectory: boolean): Promise<ArtifactKind> {
  if (isDirectory) return "source-dir";
  const head = await readHead(targetPath, 64);
  if (!head || head.length < 4) return "unknown";
  const native = sniffNative(head);
  // Content wins over a generic extension: an ELF named firmware.bin is an ELF.
  const byExt = EXT_KIND[path.extname(targetPath).toLowerCase()];
  if (byExt && byExt !== "firmware") return byExt;
  if (native) return native;
  if (isPacketCapture(head)) return "capture";
  if (byExt === "firmware" || sniffFirmwareHeader(head) || isHexFirmwareText(head)) return "firmware";
  // PK.. → zip family (an .apk/.ipa with a non-standard name, or a plain zip)
  if (head[0] === 0x50 && head[1] === 0x4b) return "zip";
  return "unknown";
}

async function readHead(file: string, n: number): Promise<Buffer | null> {
  const fh = await fs.open(file, "r").catch(() => null);
  if (!fh) return null;
  try {
    const buf = Buffer.alloc(n);
    const { bytesRead } = await fh.read(buf, 0, n, 0);
    return buf.subarray(0, bytesRead);
  } catch {
    return null;
  } finally {
    await fh.close();
  }
}

/**
 * Open an artifact and yield scannable {@link ScanUnit}s of extracted strings.
 * For zip-family artifacts, only the members relevant to the kind are read.
 */
export async function readArtifactUnits(
  targetPath: string,
  kind: ArtifactKind,
  opts: { includeResources?: boolean } = {},
): Promise<ScanUnit[]> {
  const buf = await loadArtifact(targetPath);

  if (isNativeKind(kind)) {
    return [{ name: path.basename(targetPath), text: extractStrings(buf) }];
  }
  if (kind === "firmware") {
    return [{ name: path.basename(targetPath), text: extractStrings(decodeFirmware(buf).image) }];
  }
  if (!isZipKind(kind)) {
    throw new Error(kind === "capture" ? "a packet capture holds traffic, not code (use `are pinning` or `--capture`)" : `cannot read ${kind}`);
  }

  const zip = openZipBuffer(buf);
  const want = INTERESTING[kind];
  const units: ScanUnit[] = [];
  for (const entry of zip.entries) {
    if (entry.name.endsWith("/")) continue;
    const resource = opts.includeResources === true && RESOURCE_MEMBER.test(entry.name) && !want(entry.name);
    if (!want(entry.name) && !resource) continue;
    if (entry.uncompressedSize > (resource ? MAX_RESOURCE_BYTES : MAX_ENTRY_BYTES)) continue;
    const bytes = await zip.readEntry(entry);
    if (!bytes) continue;
    // Bundled resources are only useful as text (configs, JS bundles, plists); skip opaque blobs.
    if (resource && !looksTextual(bytes)) continue;
    // Binary XML / arsc / dex / so: extract strings. Text members: keep as-is.
    const isTextual = /\.(xml|plist|sf|mf|entitlements|json|info)$/i.test(entry.name);
    const text = isTextual && looksTextual(bytes) ? bytes.toString("utf8") : extractStrings(bytes);
    units.push({ name: entry.name, text });
  }
  return units;
}

/** Map an artifact kind to the platform it most likely belongs to. */
export function platformForKind(kind: ArtifactKind): Platform | undefined {
  const map: Partial<Record<ArtifactKind, Platform>> = {
    apk: "android",
    ipa: "ios",
    hap: "harmonyos",
    pe: "windows",
    macho: "macos",
    firmware: "embedded",
  };
  return map[kind];
}
