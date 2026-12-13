/**
 * Printable-string extraction — the `strings(1)` an analyst runs first. For
 * defensive triage, the strings of DEX/.so/executables are enough to tell
 * whether a class of client-side defense is present.
 */

const MAX_STRINGS_PER_UNIT = 2 * 1024 * 1024; // cap extracted corpus per unit
const MIN_STRING_LEN = 4;

/** Extract printable ASCII and UTF-16LE strings from a buffer. */
export function extractStrings(buf: Buffer, min = MIN_STRING_LEN): string {
  const out: string[] = [];
  let budget = MAX_STRINGS_PER_UNIT;

  // ASCII runs.
  let start = -1;
  for (let i = 0; i < buf.length && budget > 0; i++) {
    const c = buf[i];
    const printable = c >= 0x20 && c <= 0x7e;
    if (printable) {
      if (start === -1) start = i;
    } else if (start !== -1) {
      if (i - start >= min) {
        const s = buf.toString("latin1", start, i);
        out.push(s);
        budget -= s.length;
      }
      start = -1;
    }
  }
  if (start !== -1 && buf.length - start >= min) {
    out.push(buf.toString("latin1", start, buf.length));
  }

  // UTF-16LE runs (common in PE/.NET metadata): printable byte followed by 0x00.
  budget = MAX_STRINGS_PER_UNIT;
  start = -1;
  let i = 0;
  for (; i + 1 < buf.length && budget > 0; i += 2) {
    const c = buf[i];
    const hi = buf[i + 1];
    const printable = hi === 0x00 && c >= 0x20 && c <= 0x7e;
    if (printable) {
      if (start === -1) start = i;
    } else if (start !== -1) {
      const len = (i - start) / 2;
      if (len >= min) {
        const s = buf.toString("utf16le", start, i);
        out.push(s);
        budget -= s.length;
      }
      start = -1;
    }
  }
  // Flush a UTF-16 run that reaches the end of the buffer.
  if (start !== -1 && (i - start) / 2 >= min) {
    out.push(buf.toString("utf16le", start, i));
  }

  return out.join("\n");
}

/** Heuristic: mostly printable bytes in the first 512 → treat as text. */
export function looksTextual(buf: Buffer): boolean {
  const n = Math.min(buf.length, 512);
  let nonPrintable = 0;
  for (let i = 0; i < n; i++) {
    const c = buf[i];
    if (c === 0 || (c < 0x09 && c !== 0x08)) nonPrintable++;
  }
  return nonPrintable / Math.max(1, n) < 0.1;
}
