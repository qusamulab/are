import { promises as fs } from "node:fs";
import path from "node:path";
import { isNativeKind, isZipKind, loadArtifact, openZip, type ArtifactKind } from "../formats/artifact.js";
import { loadFirmware, rootfsFiles } from "./firmware.js";
import { memo } from "./session.js";
import { inspectTarget } from "./target.js";
import { walkSource } from "./walk.js";

/**
 * Members — a uniform view of "the files inside this target", whether it is a
 * source/build directory, a zip-family artifact (.apk/.ipa/.hap/.zip/.aab) or
 * a lone binary. Runtime-specific modules (Unity, Flutter, Electron, Wasm) only
 * care *whether a given file exists and what is in it*, not how it is packaged.
 */

export interface Member {
  /** Forward-slash path inside the target (relative for directories). */
  name: string;
  /** Read the file's bytes; null if unreadable. */
  read(): Promise<Buffer | null>;
}

export interface MemberListing {
  kind: ArtifactKind;
  members: Member[];
}

const MAX_DIR_FILES = 30000;

/** List a target's files, or null when the target doesn't exist. Memoised per scan session. */
export function listMembers(targetPath: string): Promise<MemberListing | null> {
  return memo(`members:${targetPath}`, async () => {
    const info = await inspectTarget(targetPath);
    if (!info.exists) return null;
    const { kind } = info;

    if (kind === "source-dir") {
      const files = await walkSource(targetPath, { allFiles: true, maxFiles: MAX_DIR_FILES });
      return {
        kind,
        members: files.map((f) => ({
          name: path.relative(targetPath, f).split(path.sep).join("/"),
          read: () => fs.readFile(f).catch(() => null),
        })),
      };
    }
    if (isZipKind(kind)) {
      const zip = await openZip(targetPath);
      return {
        kind,
        members: zip.entries.filter((e) => !e.name.endsWith("/")).map((e) => ({ name: e.name, read: () => zip.readEntry(e) })),
      };
    }
    if (kind === "firmware") {
      // The image itself, then every file of the carved rootfs ("squashfs@0x40000:/bin/busybox").
      const view = await loadFirmware(targetPath);
      return {
        kind,
        members: [
          { name: path.basename(targetPath), read: () => Promise.resolve(view.decoded.image) },
          ...rootfsFiles(view).map((f) => ({ name: f.name, read: () => Promise.resolve(f.entry.read()) })),
        ],
      };
    }
    if (isNativeKind(kind)) {
      return { kind, members: [{ name: path.basename(targetPath), read: () => loadArtifact(targetPath).catch(() => null) }] };
    }
    return { kind, members: [] };
  });
}

/** Members whose path matches `re`. */
export function findMembers(listing: MemberListing, re: RegExp): Member[] {
  return listing.members.filter((m) => re.test(m.name));
}

/** Read a member as UTF-8 text ("" if unreadable). */
export async function readText(m: Member): Promise<string> {
  const b = await m.read();
  return b ? b.toString("utf8") : "";
}
