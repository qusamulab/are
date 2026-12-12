/**
 * Electron `.asar` reader.
 *
 * An asar is an *archive*, not protection: `npx asar extract app.asar out/`
 * yields every file verbatim. Layout (a Chromium "pickle"):
 *   u32 = 4 | u32 headerSize | u32 = headerSize-4 | u32 jsonLength | json… | data…
 * File data begins at 8 + headerSize; each header entry has `size` and an
 * `offset` relative to that base.
 */

export interface AsarEntry {
  /** Forward-slash path inside the archive. */
  path: string;
  size: number;
  /** Absolute offset into the asar file, or null for unpacked/linked entries. */
  offset: number | null;
  unpacked: boolean;
}

export interface Asar {
  entries: AsarEntry[];
}

interface HeaderNode {
  files?: Record<string, HeaderNode>;
  size?: number;
  offset?: string;
  unpacked?: boolean;
  link?: string;
}

const MAX_HEADER_BYTES = 64 * 1024 * 1024;

/** Parse an asar's header. Returns null if the buffer isn't a valid asar. */
export function parseAsar(buf: Buffer): Asar | null {
  if (buf.length < 16 || buf.readUInt32LE(0) !== 4) return null;
  const headerSize = buf.readUInt32LE(4);
  if (headerSize < 8 || headerSize > MAX_HEADER_BYTES || 8 + headerSize > buf.length) return null;
  const jsonLen = buf.readUInt32LE(12);
  if (16 + jsonLen > 8 + headerSize) return null;

  let root: HeaderNode;
  try {
    root = JSON.parse(buf.toString("utf8", 16, 16 + jsonLen)) as HeaderNode;
  } catch {
    return null;
  }
  if (!root || typeof root !== "object" || !root.files) return null;

  const base = 8 + headerSize;
  const entries: AsarEntry[] = [];
  const walk = (node: HeaderNode, prefix: string) => {
    for (const [name, child] of Object.entries(node.files ?? {})) {
      const p = prefix ? `${prefix}/${name}` : name;
      if (child.files) {
        walk(child, p);
      } else {
        const offset = child.offset !== undefined && !child.unpacked ? base + Number(child.offset) : null;
        entries.push({
          path: p,
          size: typeof child.size === "number" ? child.size : 0,
          offset: offset !== null && Number.isFinite(offset) ? offset : null,
          unpacked: !!child.unpacked,
        });
      }
    }
  };
  walk(root, "");
  return { entries };
}

/** Read one file's bytes out of the asar buffer. */
export function readAsarFile(buf: Buffer, entry: AsarEntry): Buffer | null {
  if (entry.offset === null || entry.offset + entry.size > buf.length) return null;
  return buf.subarray(entry.offset, entry.offset + entry.size);
}
