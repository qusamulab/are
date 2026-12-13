import { promises as fs } from "node:fs";
import path from "node:path";
import { detectKind, loadArtifact, openZip, type ArtifactKind } from "../formats/artifact.js";
import { walkSource } from "./scan.js";

/**
 * Members — a uniform view of "the files inside this target", whether it is a
 * source/build directory, a zip-family artifact (.apk/.ipa/.zip/.aab) or a lone
 * binary. Runtime-specific modules (Unity, Flutter, Electron, WebAssembly) only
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

/** List a target's files, or null when the target doesn't exist. */
export async function listMembers(targetPath: string): Promise<MemberListing | null> {
  const st = await fs.stat(targetPath).catch(() => null);
  if (!st) return null;
  const kind = await detectKind(targetPath, st.isDirectory());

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

  if (kind === "apk" || kind === "ipa" || kind === "zip") {
    const zip = await openZip(targetPath);
    return {
      kind,
      members: zip.entries
        .filter((e) => !e.name.endsWith("/"))
        .map((e) => ({ name: e.name, read: () => zip.readEntry(e) })),
    };
  }

  if (kind === "pe" || kind === "macho" || kind === "elf") {
    return {
      kind,
      members: [{ name: path.basename(targetPath), read: () => loadArtifact(targetPath).catch(() => null) }],
    };
  }
  return { kind, members: [] };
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
