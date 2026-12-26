import { crc32Le } from "./crc32.js";

/**
 * UBI reader: turns a dump of physical erase blocks (PEBs) back into logical
 * volumes. Every PEB starts with an erase-counter header ("UBI#") and, when in
 * use, a volume header ("UBI!") naming the volume and logical block it holds.
 * Blocks sit in any order, so a filesystem on UBI can't be carved in place.
 *
 * Layout reference: linux/drivers/mtd/ubi/ubi-media.h (all fields big-endian).
 */

const EC_MAGIC = 0x55424923; // "UBI#"
const VID_MAGIC = 0x55424921; // "UBI!"
const HEADER = 64;
const CRC_SEED = 0xffffffff;
const LAYOUT_VOLUME = 0x7fffefff;
/** Volume ids from here up are UBI's own bookkeeping. */
const FIRST_INTERNAL_VOLUME = 0x7fffefff - 4096;
const VTBL_RECORD = 172;
const STATIC_VOLUME = 2;
/** Bad or never-written blocks leave holes; a longer run without a header ends the UBI. */
const MAX_BLANK_PEBS = 64;

export interface UbiVolume {
  id: number;
  name: string;
  /** Logical content; unmapped blocks read as erased flash (0xFF). */
  data: Buffer;
}

export interface UbiImage {
  /** Offset just past the last erase block. */
  end: number;
  pebSize: number;
  volumes: UbiVolume[];
}

function headerAt(buf: Buffer, at: number, magic: number): boolean {
  return at + HEADER <= buf.length && buf.readUInt32BE(at) === magic && crc32Le(buf, CRC_SEED, at, at + 60) === buf.readUInt32BE(at + 60);
}

/** True when an intact UBI erase-counter header starts at `at`. */
export function isUbi(buf: Buffer, at = 0): boolean {
  return headerAt(buf, at, EC_MAGIC);
}

/** Erase-block size: the distance to the next block's header (or everything left, for a single block). */
function findPebSize(buf: Buffer, offset: number): number {
  for (let at = buf.indexOf("UBI#", offset + 1); at !== -1; at = buf.indexOf("UBI#", at + 1)) {
    if (isUbi(buf, at)) return at - offset;
  }
  return buf.length - offset;
}

/** Offsets of the erase blocks of the UBI that starts at `offset`. */
function eraseBlocks(buf: Buffer, offset: number): { pebSize: number; pebs: number[]; end: number } {
  const pebSize = findPebSize(buf, offset);
  const pebs: number[] = [];
  let end = offset;
  for (let at = offset, blank = 0; at + HEADER <= buf.length && blank <= MAX_BLANK_PEBS; at += pebSize) {
    if (!isUbi(buf, at)) {
      blank++;
      continue;
    }
    blank = 0;
    pebs.push(at);
    end = Math.min(at + pebSize, buf.length);
  }
  return { pebSize, pebs, end };
}

/** Offset just past the UBI that starts at `at`. */
export function ubiEnd(buf: Buffer, at = 0): number {
  return isUbi(buf, at) ? eraseBlocks(buf, at).end : at;
}

interface Leb {
  /** Where the block's data starts, and how much of it there is. */
  start: number;
  length: number;
  sequence: bigint;
}

interface RawVolume {
  isStatic: boolean;
  lebSize: number;
  lebs: Map<number, Leb>;
}

/** Rebuild the volumes of the UBI at `offset`, or null when there is none. */
export function readUbi(buf: Buffer, offset = 0): UbiImage | null {
  if (!isUbi(buf, offset)) return null;
  const { pebSize, pebs, end } = eraseBlocks(buf, offset);
  const raw = new Map<number, RawVolume>();
  for (const peb of pebs) {
    const vid = peb + buf.readUInt32BE(peb + 16);
    const dataOffset = buf.readUInt32BE(peb + 20);
    if (dataOffset >= pebSize || !headerAt(buf, vid, VID_MAGIC)) continue; // a free block
    const isStatic = buf[vid + 5] === STATIC_VOLUME;
    const id = buf.readUInt32BE(vid + 8);
    const lnum = buf.readUInt32BE(vid + 12);
    const lebSize = pebSize - dataOffset - buf.readUInt32BE(vid + 28);
    if (lebSize <= 0) continue;
    const start = peb + dataOffset;
    const used = isStatic ? Math.min(buf.readUInt32BE(vid + 20), lebSize) : lebSize;
    const leb: Leb = { start, length: Math.max(0, Math.min(used, buf.length - start)), sequence: buf.readBigUInt64BE(vid + 40) };
    let volume = raw.get(id);
    if (!volume) raw.set(id, (volume = { isStatic, lebSize, lebs: new Map() }));
    // After an interrupted update two blocks claim the same place; the newer one counts.
    const current = volume.lebs.get(lnum);
    if (!current || leb.sequence > current.sequence) volume.lebs.set(lnum, leb);
  }

  const names = volumeNames(buf, raw.get(LAYOUT_VOLUME));
  const result: UbiImage = { end, pebSize, volumes: [] };
  // A volume can't be larger than the flash it came from, whatever its block numbers claim.
  let budget = 2 * Math.max(end - offset, pebSize);
  for (const [id, volume] of [...raw].sort((a, b) => a[0] - b[0])) {
    if (id >= FIRST_INTERNAL_VOLUME) continue;
    const name = names.get(id) ?? `volume ${id}`;
    let last = 0;
    for (const lnum of volume.lebs.keys()) last = Math.max(last, lnum);
    const tail = volume.isStatic ? volume.lebs.get(last)!.length : volume.lebSize;
    const size = last * volume.lebSize + tail;
    if (size > budget) continue;
    budget -= size;
    const data = Buffer.alloc(size, 0xff);
    for (const [lnum, leb] of volume.lebs) buf.copy(data, lnum * volume.lebSize, leb.start, leb.start + leb.length);
    result.volumes.push({ id, name, data });
  }
  return result;
}

/** Volume names from the layout volume's table (record index = volume id). */
function volumeNames(buf: Buffer, layout: RawVolume | undefined): Map<number, string> {
  const names = new Map<number, string>();
  for (const leb of layout?.lebs.values() ?? []) {
    for (let id = 0, at = leb.start; at + VTBL_RECORD <= leb.start + leb.length; id++, at += VTBL_RECORD) {
      if (crc32Le(buf, CRC_SEED, at, at + 168) !== buf.readUInt32BE(at + 168)) break;
      const length = Math.min(buf.readUInt16BE(at + 14), 127);
      if (length && !names.has(id)) names.set(id, buf.toString("utf8", at + 16, at + 16 + length));
    }
  }
  return names;
}
