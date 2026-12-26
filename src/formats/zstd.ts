import zlib from "node:zlib";

type Zstd = (data: Buffer, options: { maxOutputLength: number }) => Buffer;
const native = (zlib as unknown as { zstdDecompressSync?: Zstd }).zstdDecompressSync;

/** Zstandard through Node's own zlib; null on versions that don't have it (before 22.15). */
export const zstdDecompress: ((data: Buffer, max: number) => Buffer) | null = native
  ? (data, max) => native(data, { maxOutputLength: max })
  : null;
