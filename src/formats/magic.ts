/**
 * Magic-byte sniffing shared by every parser and module, so "is this a native
 * binary / a capture / a firmware image?" has exactly one answer.
 */

export type NativeFormat = "elf" | "macho" | "pe";

/** Fat (universal) Mach-O shares 0xCAFEBABE with Java class files; real fat headers hold a handful of slices. */
function plausibleFat(buf: Buffer): boolean {
  if (buf.length < 8) return false;
  const n = buf.readUInt32BE(4);
  return n > 0 && n <= 30;
}

/** ELF / Mach-O (thin or fat) / PE from the first bytes; null otherwise. */
export function sniffNative(buf: Buffer): NativeFormat | null {
  if (buf.length < 4) return null;
  if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) return "elf";
  if (buf[0] === 0x4d && buf[1] === 0x5a) return "pe";
  const be = buf.readUInt32BE(0);
  if (be === 0xfeedface || be === 0xcefaedfe || be === 0xfeedfacf || be === 0xcffaedfe) return "macho";
  if ((be === 0xcafebabe || be === 0xcafebabf) && plausibleFat(buf)) return "macho";
  if ((be === 0xbebafeca || be === 0xbfbafeca) && buf.length >= 8 && buf.readUInt32LE(4) > 0 && buf.readUInt32LE(4) <= 30) return "macho";
  return null;
}

export function isNativeBinary(buf: Buffer): boolean {
  return sniffNative(buf) !== null;
}

/** pcap (µs/ns, either byte order) or pcapng section header. */
export function isPacketCapture(buf: Buffer): boolean {
  if (buf.length < 4) return false;
  const be = buf.readUInt32BE(0);
  return be === 0xa1b2c3d4 || be === 0xd4c3b2a1 || be === 0xa1b23c4d || be === 0x4d3cb2a1 || be === 0x0a0d0d0a;
}

/** The magic plus the type of a node JFFS2 starts an erase block with (dirent, inode, clean marker, padding, summary). */
const JFFS2_NODE_STARTS = new Set(
  [0xe001, 0xe002, 0x2003, 0x2004, 0x2006].flatMap((type) => [
    ((0x1985 << 16) | type) >>> 0, // big-endian flash
    ((0x8519 << 16) | ((type & 0xff) << 8) | (type >>> 8)) >>> 0, // little-endian flash
  ]),
);

/** Container/firmware headers commonly found at offset 0 of an embedded image. */
export function sniffFirmwareHeader(buf: Buffer): string | null {
  if (buf.length < 4) return null;
  const be = buf.readUInt32BE(0);
  if (be === 0x27051956) return "uImage";
  if (be === 0xd00dfeed) return "FIT/device-tree";
  const ascii = buf.toString("latin1", 0, 4);
  if (ascii === "hsqs" || ascii === "sqsh") return "SquashFS";
  if (ascii === "UF2\n") return "UF2";
  if (be === 0x28cd3d45 || be === 0x453dcd28) return "CramFS";
  if (ascii === "UBI#") return "UBI";
  if (be === 0x31181006) return "UBIFS";
  if (JFFS2_NODE_STARTS.has(be)) return "JFFS2";
  if (buf.length >= 8 && buf.toString("latin1", 0, 8) === "ANDROID!") return "Android boot image";
  return null;
}

/** Intel HEX / Motorola S-record text firmware. */
export function isHexFirmwareText(buf: Buffer): boolean {
  const head = buf.toString("latin1", 0, Math.min(buf.length, 64));
  return /^:[0-9A-Fa-f]{10,}\r?\n/.test(head) || /^S[0-9][0-9A-Fa-f]{6,}\r?\n/.test(head);
}
