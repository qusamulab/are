/**
 * Dependency-free LZMA / LZMA2 / .xz decoder.
 *
 * Node's zlib has gzip, brotli and (recent releases) zstd, but no xz — and xz
 * is what most Linux firmware uses inside SquashFS (OpenWrt, Buildroot,
 * vendor SDKs). This is a straightforward port of the reference range decoder
 * (xz-embedded / LZMA SDK), decode-only, enough to read filesystem blocks.
 *
 * Supported containers:
 *  - `.xz` streams with LZMA2 as the last filter (optional delta/BCJ filters are
 *    rejected: SquashFS rarely uses them and we would rather say so than guess);
 *  - legacy `.lzma` ("LZMA-alone": 13-byte header), used by SquashFS `lzma`.
 *
 * Checksums are not verified: we read our own users' images defensively, and a
 * corrupt block simply fails to decode later.
 */

export class LzmaError extends Error {}

const kNumStates = 12;
const kMatchMinLen = 2;
const kEndPosModelIndex = 14;
const kNumFullDistances = 128;
const kNumAlignBits = 4;
const kNumLenToPosStates = 4;

class RangeDecoder {
  range = 0xffffffff;
  code = 0;
  constructor(
    private buf: Uint8Array,
    public pos: number,
    private end: number,
  ) {
    if (this.byte() !== 0) throw new LzmaError("bad range coder header");
    for (let i = 0; i < 4; i++) this.code = ((this.code << 8) | this.byte()) >>> 0;
  }
  private byte(): number {
    if (this.pos >= this.end) throw new LzmaError("truncated LZMA data");
    return this.buf[this.pos++];
  }
  private normalize(): void {
    if (this.range < 0x01000000) {
      this.range = (this.range << 8) >>> 0;
      this.code = ((this.code << 8) | this.byte()) >>> 0;
    }
  }
  bit(probs: Uint16Array, i: number): number {
    const p = probs[i];
    const bound = (this.range >>> 11) * p;
    let r: number;
    if (this.code < bound) {
      this.range = bound;
      probs[i] = p + ((2048 - p) >>> 5);
      r = 0;
    } else {
      this.range = (this.range - bound) >>> 0;
      this.code = (this.code - bound) >>> 0;
      probs[i] = p - (p >>> 5);
      r = 1;
    }
    this.normalize();
    return r;
  }
  direct(n: number): number {
    let res = 0;
    for (; n > 0; n--) {
      this.range >>>= 1;
      let t = 0;
      if (this.code >= this.range) {
        this.code = (this.code - this.range) >>> 0;
        t = 1;
      }
      res = ((res << 1) | t) >>> 0;
      this.normalize();
    }
    return res;
  }
  tree(probs: Uint16Array, base: number, bits: number): number {
    let m = 1;
    for (let i = 0; i < bits; i++) m = (m << 1) | this.bit(probs, base + m);
    return m - (1 << bits);
  }
  reverseTree(probs: Uint16Array, base: number, bits: number): number {
    let m = 1;
    let sym = 0;
    for (let i = 0; i < bits; i++) {
      const b = this.bit(probs, base + m);
      m = (m << 1) | b;
      sym |= b << i;
    }
    return sym;
  }
}

/** Growable output that doubles as the LZ dictionary (we keep the whole output). */
class Output {
  buf: Uint8Array;
  len = 0;
  constructor(
    hint: number,
    private limit: number,
  ) {
    this.buf = new Uint8Array(Math.min(Math.max(1024, hint), limit));
  }
  private grow(need: number): void {
    if (need > this.limit) throw new LzmaError("decompressed size exceeds limit");
    let n = Math.max(1, this.buf.length);
    while (n < need) n *= 2;
    const next = new Uint8Array(Math.min(n, this.limit));
    next.set(this.buf.subarray(0, this.len));
    this.buf = next;
  }
  put(b: number): void {
    if (this.len >= this.buf.length) this.grow(this.len + 1);
    this.buf[this.len++] = b;
  }
  copy(dist: number, n: number): void {
    if (dist > this.len || dist <= 0) throw new LzmaError("match distance out of range");
    if (this.len + n > this.buf.length) this.grow(this.len + n);
    let src = this.len - dist;
    for (let i = 0; i < n; i++) this.buf[this.len++] = this.buf[src++];
  }
  append(bytes: Uint8Array): void {
    if (this.len + bytes.length > this.buf.length) this.grow(this.len + bytes.length);
    this.buf.set(bytes, this.len);
    this.len += bytes.length;
  }
  byteAt(back: number): number {
    return this.len >= back ? this.buf[this.len - back] : 0;
  }
  result(): Buffer {
    return Buffer.from(this.buf.buffer, this.buf.byteOffset, this.len);
  }
}

class LenDecoder {
  choice = new Uint16Array(2).fill(1024);
  low = new Uint16Array(16 << 3).fill(1024);
  mid = new Uint16Array(16 << 3).fill(1024);
  high = new Uint16Array(256).fill(1024);
  decode(rc: RangeDecoder, posState: number): number {
    if (rc.bit(this.choice, 0) === 0) return rc.tree(this.low, posState << 3, 3);
    if (rc.bit(this.choice, 1) === 0) return 8 + rc.tree(this.mid, posState << 3, 3);
    return 16 + rc.tree(this.high, 0, 8);
  }
}

interface Props {
  lc: number;
  lp: number;
  pb: number;
}

/** LZMA decoder state; persists across LZMA2 chunks unless reset. */
class LzmaState {
  props!: Props;
  literal!: Uint16Array;
  isMatch = new Uint16Array(kNumStates << 4);
  isRep = new Uint16Array(kNumStates);
  isRepG0 = new Uint16Array(kNumStates);
  isRepG1 = new Uint16Array(kNumStates);
  isRepG2 = new Uint16Array(kNumStates);
  isRep0Long = new Uint16Array(kNumStates << 4);
  posSlot = new Uint16Array(kNumLenToPosStates << 6);
  posDecoders = new Uint16Array(1 + kNumFullDistances - kEndPosModelIndex);
  align = new Uint16Array(1 << kNumAlignBits);
  lenDec = new LenDecoder();
  repLenDec = new LenDecoder();
  state = 0;
  reps = [0, 0, 0, 0];

  setProps(p: Props): void {
    if (p.lc > 8 || p.lp > 4 || p.pb > 4) throw new LzmaError("bad LZMA properties");
    this.props = p;
  }

  reset(): void {
    this.literal = new Uint16Array(0x300 << (this.props.lc + this.props.lp)).fill(1024);
    for (const a of [this.isMatch, this.isRep, this.isRepG0, this.isRepG1, this.isRepG2, this.isRep0Long, this.posSlot, this.posDecoders, this.align]) a.fill(1024);
    this.lenDec = new LenDecoder();
    this.repLenDec = new LenDecoder();
    this.state = 0;
    this.reps = [0, 0, 0, 0];
  }

  /**
   * Decode until `out` reaches `untilLen` (when known) or the end marker.
   * Returns true when an end marker was seen.
   */
  decode(rc: RangeDecoder, out: Output, untilLen: number, allowEndMarker: boolean): boolean {
    const { lc, lp, pb } = this.props;
    const pbMask = (1 << pb) - 1;
    const lpMask = (1 << lp) - 1;
    while (out.len < untilLen) {
      const posState = out.len & pbMask;
      if (rc.bit(this.isMatch, (this.state << 4) + posState) === 0) {
        const prev = out.byteAt(1);
        const base = 0x300 * (((out.len & lpMask) << lc) + (prev >>> (8 - lc)));
        let sym = 1;
        if (this.state >= 7) {
          let matchByte = out.byteAt(this.reps[0] + 1);
          do {
            const matchBit = (matchByte >>> 7) & 1;
            matchByte <<= 1;
            const b = rc.bit(this.literal, base + ((1 + matchBit) << 8) + sym);
            sym = (sym << 1) | b;
            if (matchBit !== b) break;
          } while (sym < 0x100);
        }
        while (sym < 0x100) sym = (sym << 1) | rc.bit(this.literal, base + sym);
        out.put(sym & 0xff);
        this.state = this.state < 4 ? 0 : this.state < 10 ? this.state - 3 : this.state - 6;
        continue;
      }

      let len: number;
      if (rc.bit(this.isRep, this.state) !== 0) {
        if (out.len === 0) throw new LzmaError("rep match at start");
        if (rc.bit(this.isRepG0, this.state) === 0) {
          if (rc.bit(this.isRep0Long, (this.state << 4) + posState) === 0) {
            this.state = this.state < 7 ? 9 : 11;
            out.copy(this.reps[0] + 1, 1);
            continue;
          }
        } else {
          let dist: number;
          if (rc.bit(this.isRepG1, this.state) === 0) {
            dist = this.reps[1];
          } else {
            if (rc.bit(this.isRepG2, this.state) === 0) {
              dist = this.reps[2];
            } else {
              dist = this.reps[3];
              this.reps[3] = this.reps[2];
            }
            this.reps[2] = this.reps[1];
          }
          this.reps[1] = this.reps[0];
          this.reps[0] = dist;
        }
        len = this.repLenDec.decode(rc, posState);
        this.state = this.state < 7 ? 8 : 11;
      } else {
        this.reps[3] = this.reps[2];
        this.reps[2] = this.reps[1];
        this.reps[1] = this.reps[0];
        len = this.lenDec.decode(rc, posState);
        this.state = this.state < 7 ? 7 : 10;
        const lenState = Math.min(len, kNumLenToPosStates - 1);
        const slot = rc.tree(this.posSlot, lenState << 6, 6);
        let dist: number;
        if (slot < 4) {
          dist = slot;
        } else {
          const direct = (slot >>> 1) - 1;
          dist = ((2 | (slot & 1)) << direct) >>> 0;
          if (slot < kEndPosModelIndex) {
            dist = (dist + rc.reverseTree(this.posDecoders, dist - slot - 1, direct)) >>> 0;
          } else {
            dist = (dist + ((rc.direct(direct - kNumAlignBits) << kNumAlignBits) >>> 0)) >>> 0;
            dist = (dist + rc.reverseTree(this.align, 0, kNumAlignBits)) >>> 0;
          }
        }
        if (dist === 0xffffffff) {
          if (!allowEndMarker) throw new LzmaError("unexpected end marker");
          return true;
        }
        this.reps[0] = dist;
      }
      len += kMatchMinLen;
      // Posterior bounds: never write past the expected size.
      const n = Math.min(len, untilLen - out.len);
      out.copy(this.reps[0] + 1, n);
    }
    return false;
  }
}

function parsePropsByte(b: number): Props {
  if (b >= 9 * 5 * 5) throw new LzmaError("bad LZMA properties byte");
  const lc = b % 9;
  const rest = Math.floor(b / 9);
  return { lc, lp: rest % 5, pb: Math.floor(rest / 5) };
}

const DEFAULT_LIMIT = 256 * 1024 * 1024;

/** Decode a legacy `.lzma` ("LZMA-alone") stream. */
export function decompressLzmaAlone(input: Uint8Array, limit = DEFAULT_LIMIT): Buffer {
  if (input.length < 13) throw new LzmaError("truncated .lzma header");
  const st = new LzmaState();
  st.setProps(parsePropsByte(input[0]));
  st.reset();
  const lo = input[5] | (input[6] << 8) | (input[7] << 16) | (input[8] << 24);
  const hi = input[9] | (input[10] << 8) | (input[11] << 16) | (input[12] << 24);
  const known = !(lo === -1 && hi === -1);
  const size = known ? (hi >>> 0) * 2 ** 32 + (lo >>> 0) : Infinity;
  if (known && size > limit) throw new LzmaError("decompressed size exceeds limit");
  const out = new Output(known ? size : input.length * 4, limit);
  const rc = new RangeDecoder(input, 13, input.length);
  st.decode(rc, out, known ? size : limit, true);
  return out.result();
}

/** Decode raw LZMA2 chunks starting at `pos`; returns the output and the position after the end chunk. */
function decodeLzma2(input: Uint8Array, pos: number, end: number, out: Output): number {
  const st = new LzmaState();
  let needProps = true;
  let needDictReset = true;
  while (true) {
    if (pos >= end) throw new LzmaError("truncated LZMA2 stream");
    const control = input[pos++];
    if (control === 0x00) return pos;
    if (control === 0x01 || control === 0x02) {
      if (control === 0x02 && needDictReset) throw new LzmaError("LZMA2: missing dictionary reset");
      needDictReset = false;
      if (pos + 2 > end) throw new LzmaError("truncated LZMA2 chunk");
      const size = ((input[pos] << 8) | input[pos + 1]) + 1;
      pos += 2;
      if (pos + size > end) throw new LzmaError("truncated LZMA2 chunk");
      out.append(input.subarray(pos, pos + size));
      pos += size;
      continue;
    }
    if (control < 0x80) throw new LzmaError("bad LZMA2 control byte");
    if (pos + 4 > end) throw new LzmaError("truncated LZMA2 chunk");
    const unpacked = ((control & 0x1f) << 16) + (input[pos] << 8) + input[pos + 1] + 1;
    const packed = (input[pos + 2] << 8) + input[pos + 3] + 1;
    pos += 4;
    const reset = (control >>> 5) & 3; // 0 none, 1 state, 2 state+props, 3 state+props+dict
    if (reset === 3) needDictReset = false;
    else if (needDictReset) throw new LzmaError("LZMA2: missing dictionary reset");
    if (reset >= 2) {
      if (pos >= end) throw new LzmaError("truncated LZMA2 chunk");
      const props = parsePropsByte(input[pos++]);
      if (props.lc + props.lp > 4) throw new LzmaError("LZMA2: lc + lp > 4");
      st.setProps(props);
      needProps = false;
    } else if (needProps) throw new LzmaError("LZMA2: missing properties");
    if (reset >= 1) st.reset();
    if (pos + packed > end) throw new LzmaError("truncated LZMA2 chunk");
    const rc = new RangeDecoder(input, pos, pos + packed);
    st.decode(rc, out, out.len + unpacked, false);
    pos += packed;
  }
}

function readVli(input: Uint8Array, pos: { p: number }, end: number): number {
  let n = 0;
  let mul = 1;
  for (let i = 0; i < 9; i++) {
    if (pos.p >= end) throw new LzmaError("truncated xz varint");
    const b = input[pos.p++];
    n += (b & 0x7f) * mul;
    if (!(b & 0x80)) return n;
    mul *= 128;
  }
  throw new LzmaError("bad xz varint");
}

const XZ_MAGIC = [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00];
const CHECK_SIZE = [0, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64];

/** Decode a `.xz` stream (one or more blocks; LZMA2 filter only). */
export function decompressXz(input: Uint8Array, limit = DEFAULT_LIMIT): Buffer {
  for (let i = 0; i < 6; i++) if (input[i] !== XZ_MAGIC[i]) throw new LzmaError("not an xz stream");
  if (input.length < 12) throw new LzmaError("truncated xz header");
  const checkType = input[7] & 0x0f;
  const checkSize = CHECK_SIZE[checkType];
  const out = new Output(input.length * 4, limit);
  let pos = 12;
  const end = input.length;
  while (true) {
    if (pos >= end) throw new LzmaError("truncated xz stream");
    const hsByte = input[pos];
    if (hsByte === 0x00) break; // index follows: we're done
    const headerSize = (hsByte + 1) * 4;
    const hEnd = pos + headerSize;
    if (hEnd > end) throw new LzmaError("truncated xz block header");
    const flags = input[pos + 1];
    const c = { p: pos + 2 };
    if (flags & 0x40) readVli(input, c, hEnd); // compressed size
    if (flags & 0x80) readVli(input, c, hEnd); // uncompressed size
    const nFilters = (flags & 0x03) + 1;
    for (let i = 0; i < nFilters; i++) {
      const id = readVli(input, c, hEnd);
      const propSize = readVli(input, c, hEnd);
      if (i < nFilters - 1 || id !== 0x21) {
        throw new LzmaError(id === 0x21 ? "xz: LZMA2 must be the last filter" : `xz: unsupported filter 0x${id.toString(16)} (BCJ/delta)`);
      }
      c.p += propSize;
    }
    const blockStart = out.len;
    let p = decodeLzma2(input, hEnd, end, out);
    const unpaddedCompressed = p - pos;
    p += (4 - (unpaddedCompressed % 4)) % 4; // block padding
    p += checkSize;
    pos = p;
    if (out.len < blockStart) throw new LzmaError("xz: bad block");
  }
  return out.result();
}

/** Raw LZMA2 chunks (no xz framing). Exported for tests. */
export function decompressLzma2(input: Uint8Array, limit = DEFAULT_LIMIT): Buffer {
  const out = new Output(input.length * 4, limit);
  decodeLzma2(input, 0, input.length, out);
  return out.result();
}
