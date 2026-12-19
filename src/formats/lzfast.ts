/**
 * Byte-oriented LZ77 decoders used by SquashFS: LZ4 (block format) and LZO1X.
 * Both are bounded by `maxOut` (the filesystem block size).
 */

/** LZ4 *block* decoder (no frame format) — what SquashFS `-comp lz4` stores. */
export function decompressLz4Block(input: Uint8Array, maxOut: number): Buffer {
  const out = Buffer.alloc(maxOut);
  let ip = 0;
  let op = 0;
  const end = input.length;
  while (ip < end) {
    const token = input[ip++];
    let lit = token >>> 4;
    if (lit === 15) {
      let b: number;
      do {
        if (ip >= end) throw new Error("lz4: truncated literal length");
        b = input[ip++];
        lit += b;
      } while (b === 255);
    }
    if (ip + lit > end || op + lit > maxOut) throw new Error("lz4: literal overrun");
    out.set(input.subarray(ip, ip + lit), op);
    ip += lit;
    op += lit;
    if (ip >= end) break; // last sequence has literals only
    if (ip + 2 > end) throw new Error("lz4: truncated offset");
    const offset = input[ip] | (input[ip + 1] << 8);
    ip += 2;
    if (offset === 0 || offset > op) throw new Error("lz4: bad offset");
    let len = token & 15;
    if (len === 15) {
      let b: number;
      do {
        if (ip >= end) throw new Error("lz4: truncated match length");
        b = input[ip++];
        len += b;
      } while (b === 255);
    }
    len += 4;
    if (op + len > maxOut) throw new Error("lz4: match overrun");
    let src = op - offset;
    for (let i = 0; i < len; i++) out[op++] = out[src++];
  }
  return out.subarray(0, op);
}

/**
 * LZO1X decoder (the standard liblzo2 bitstream, which `mksquashfs -comp lzo`
 * writes). Follows the instruction table in the Linux kernel's
 * Documentation/staging/lzo.rst.
 */
export function decompressLzo1x(input: Uint8Array, maxOut: number): Buffer {
  const out = Buffer.alloc(maxOut);
  let ip = 0;
  let op = 0;
  const end = input.length;
  const byte = () => {
    if (ip >= end) throw new Error("lzo: truncated input");
    return input[ip++];
  };
  const extLen = (base: number) => {
    let n = 0;
    while (true) {
      const b = byte();
      if (b !== 0) return n + base + b;
      n += 255;
    }
  };
  const literals = (n: number) => {
    if (ip + n > end || op + n > maxOut) throw new Error("lzo: literal overrun");
    out.set(input.subarray(ip, ip + n), op);
    ip += n;
    op += n;
  };
  const match = (dist: number, len: number) => {
    if (dist <= 0 || dist > op || op + len > maxOut) throw new Error("lzo: bad match");
    let src = op - dist;
    for (let i = 0; i < len; i++) out[op++] = out[src++];
  };

  let state = 0;
  if (end > 0 && input[0] > 17) {
    const n = byte() - 17;
    literals(n);
    state = n < 4 ? n : 4;
  }
  while (true) {
    const t = byte();
    let s: number;
    if (t < 16) {
      if (state === 0) {
        literals(t === 0 ? extLen(15) + 3 : t + 3);
        state = 4;
        continue;
      }
      const h = byte();
      if (state < 4) match((h << 2) + (t >> 2) + 1, 2);
      else match((h << 2) + (t >> 2) + 2049, 3);
      s = t & 3;
    } else if (t < 32) {
      const len = (t & 7) === 0 ? extLen(7) + 2 : (t & 7) + 2;
      const d = byte() | (byte() << 8);
      const dist = ((t & 8) << 11) + (d >> 2);
      if (dist === 0) return out.subarray(0, op); // end of stream
      match(dist + 16384, len);
      s = d & 3;
    } else if (t < 64) {
      const len = (t & 31) === 0 ? extLen(31) + 2 : (t & 31) + 2;
      const d = byte() | (byte() << 8);
      match((d >> 2) + 1, len);
      s = d & 3;
    } else {
      const h = byte();
      match((h << 3) + ((t >> 2) & 7) + 1, (t >> 5) + 1);
      s = t & 3;
    }
    literals(s);
    state = s;
  }
}
