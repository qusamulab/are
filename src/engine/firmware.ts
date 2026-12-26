import { loadArtifact } from "../formats/artifact.js";
import { carveFilesystems, decodeFirmware, findEmbedded, type DecodedFirmware, type Embedded } from "../formats/firmware.js";
import type { CarvedFs, FsEntry } from "../formats/rootfs.js";
import { memo } from "./session.js";

/**
 * A firmware target, opened once per scan session: the decoded flash bytes,
 * the containers a signature scan finds in it, and every filesystem
 * carved out of it. Embedded modules, `binary-hardening`, `secret-leak` and the
 * other unit/member-based checks all read the same view, so a 30 MB image is
 * decoded and its rootfs walked once per run.
 */
export interface FirmwareView {
  decoded: DecodedFirmware;
  embedded: Embedded[];
  filesystems: CarvedFs[];
}

export function loadFirmware(targetPath: string): Promise<FirmwareView> {
  return memo(`firmware:${targetPath}`, async () => {
    const decoded = decodeFirmware(await loadArtifact(targetPath));
    const embedded = findEmbedded(decoded.image);
    return { decoded, embedded, filesystems: carveFilesystems(decoded.image, embedded) };
  });
}

/** "squashfs@0x40000", or "ubi@0x40000/rootfs" for a UBI volume — names a carved filesystem in evidence and member paths. */
export function rootfsLabel(fs: CarvedFs): string {
  const at = `@0x${fs.offset.toString(16)}`;
  return fs.volume === undefined ? `${fs.kind.toLowerCase()}${at}` : `ubi${at}/${fs.volume}`;
}

export interface RootfsFile {
  /** "squashfs@0x40000:/etc/shadow" */
  name: string;
  fs: CarvedFs;
  entry: FsEntry;
}

/** Every regular file across the carved filesystems. */
export function rootfsFiles(view: FirmwareView): RootfsFile[] {
  const out: RootfsFile[] = [];
  for (const fs of view.filesystems) {
    const label = rootfsLabel(fs);
    for (const entry of fs.entries) if (entry.type === "file") out.push({ name: `${label}:${entry.path}`, fs, entry });
  }
  return out;
}

/** One-line summary per carved filesystem, for finding evidence. */
export function rootfsSummary(view: FirmwareView): string[] {
  return view.filesystems.map((fs) => {
    const files = fs.entries.filter((e) => e.type === "file").length;
    const volume = fs.volume === undefined ? "" : ` in UBI volume "${fs.volume}"`;
    const base = `${fs.kind} @ 0x${fs.offset.toString(16)}${volume} (${fs.compression})`;
    if (fs.error && fs.entries.length === 0) return `${base}: not extracted — ${fs.error}`;
    return `${base}: ${files} file(s) extracted${fs.truncated ? " (truncated)" : ""}${fs.error ? ` — partial: ${fs.error}` : ""}`;
  });
}
