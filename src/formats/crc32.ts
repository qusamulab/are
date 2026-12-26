/**
 * CRC-32 as Linux flash filesystems use it (`crc32_le`): the seed is explicit
 * and the result is *not* inverted. JFFS2 seeds with 0, UBI and UBIFS with ~0.
 */

const TABLE = new Uint32Array(256).map((_, n) => {
  for (let k = 0; k < 8; k++) n = n & 1 ? (n >>> 1) ^ 0xedb88320 : n >>> 1;
  return n >>> 0;
});

export function crc32Le(buf: Uint8Array, seed: number, start = 0, end = buf.length): number {
  let c = seed >>> 0;
  for (let i = start; i < end; i++) c = TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return c >>> 0;
}
