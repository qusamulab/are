/**
 * Shared shape for filesystems carved out of a firmware image (SquashFS,
 * CramFS, JFFS2, UBIFS), so modules can run over the extracted rootfs the same way they run
 * over a source tree or an APK's members.
 */

export type FsEntryType = "file" | "dir" | "symlink" | "other";

export interface FsEntry {
  /** Absolute path inside the filesystem ("/etc/shadow"). */
  path: string;
  type: FsEntryType;
  /** POSIX permission bits incl. setuid/setgid/sticky (0o7777). */
  mode: number;
  size: number;
  /** Symlink target. */
  target?: string;
  /** Decompress a regular file's content; null when unreadable or over the size limit. */
  read(): Buffer | null;
}

export interface CarvedFs {
  kind: "SquashFS" | "CramFS" | "JFFS2" | "UBIFS";
  /** Offset of the filesystem in the decoded image. */
  offset: number;
  /** UBI volume the filesystem lives in; `offset` is then where the UBI starts. */
  volume?: string;
  /** Compression codec ("gzip", "xz", "lz4", "zstd", "lzma", "lzo"…). */
  compression: string;
  entries: FsEntry[];
  /** True when entry/byte limits stopped the walk early. */
  truncated: boolean;
  /** Set when the filesystem was found but couldn't be (fully) read. */
  error?: string;
}

export interface CarveLimits {
  maxEntries: number;
  /** Files larger than this are listed but `read()` returns null. */
  maxFileBytes: number;
  /** Total bytes all `read()`s of one filesystem may decompress; reads past it return null. */
  maxTotalBytes?: number;
}

export const DEFAULT_CARVE_LIMITS: CarveLimits = { maxEntries: 20000, maxFileBytes: 32 * 1024 * 1024, maxTotalBytes: 512 * 1024 * 1024 };

/** Decompression budget shared by every file of one carved filesystem. */
export class ReadBudget {
  private remaining: number;
  constructor(limits: CarveLimits) {
    this.remaining = limits.maxTotalBytes ?? Infinity;
  }
  /** Reserve `n` bytes; false once the budget is spent. */
  take(n: number): boolean {
    if (n > this.remaining) return false;
    this.remaining -= n;
    return true;
  }
}

const S_IFMT = 0o170000;
export function entryType(mode: number): FsEntryType {
  switch (mode & S_IFMT) {
    case 0o040000:
      return "dir";
    case 0o100000:
      return "file";
    case 0o120000:
      return "symlink";
    default:
      return "other";
  }
}

/**
 * Cache a lazy read so every module decompressing /etc/shadow pays once.
 * `size` (the file's declared size) is charged to `budget` before reading.
 */
export function lazy(fn: () => Buffer | null, budget?: ReadBudget, size = 0): () => Buffer | null {
  let done = false;
  let value: Buffer | null = null;
  return () => {
    if (!done) {
      done = true;
      try {
        value = !budget || budget.take(size) ? fn() : null;
      } catch {
        value = null;
      }
    }
    return value;
  };
}
