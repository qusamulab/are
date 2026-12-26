/**
 * Property list reader: XML, and the binary form ("bplist00") that Xcode
 * converts Info.plist to when it builds an app. Lenient about syntax and strict
 * about size, since binary plists can share or nest objects without bound.
 *
 * Binary layout reference: CoreFoundation's CFBinaryPList.c.
 */

export type PlistValue = string | number | boolean | Date | Buffer | null | PlistValue[] | PlistDict;
export interface PlistDict {
  [key: string]: PlistValue;
}

const MAX_NODES = 200_000;
const MAX_DEPTH = 64;
/** Seconds between the Unix epoch and Apple's (2001-01-01). */
const APPLE_EPOCH = 978_307_200;

export function isPlistDict(v: PlistValue | undefined): v is PlistDict {
  return typeof v === "object" && v !== null && !Array.isArray(v) && !(v instanceof Date) && !Buffer.isBuffer(v);
}

/** A dictionary without a prototype, so a key such as "__proto__" is only a key. */
const newDict = (): PlistDict => Object.create(null) as PlistDict;

class Budget {
  private left = MAX_NODES;
  enter(depth: number): void {
    if (--this.left < 0 || depth > MAX_DEPTH) throw new Error("property list is too large or too deeply nested");
  }
}

/** Parse either form; throws when `buf` is not a readable property list. */
export function parsePlist(buf: Buffer): PlistValue {
  return buf.toString("latin1", 0, 6) === "bplist" ? parseBinary(buf) : parseXml(buf.toString("utf8"));
}

// ── binary ─────────────────────────────────────────────────────────────────

function parseBinary(buf: Buffer): PlistValue {
  if (buf.length < 40) throw new Error("truncated binary property list");
  const uint = (at: number, size: number): number => {
    if (size < 1 || at < 0 || at + size > buf.length) throw new Error("malformed binary property list");
    let v = 0;
    for (let i = 0; i < size; i++) v = v * 256 + buf[at + i];
    return v;
  };
  const trailer = buf.length - 32;
  const offsetSize = buf[trailer + 6];
  const refSize = buf[trailer + 7];
  const count = uint(trailer + 8, 8);
  const top = uint(trailer + 16, 8);
  const table = uint(trailer + 24, 8);
  const budget = new Budget();

  const read = (ref: number, depth: number): PlistValue => {
    budget.enter(depth);
    if (ref >= count) throw new Error("malformed binary property list");
    const at = uint(table + ref * offsetSize, offsetSize);
    const marker = uint(at, 1);
    const kind = marker >>> 4;
    const low = marker & 0x0f;
    if (kind === 0x0) return low === 0x8 ? false : low === 0x9 ? true : null;
    if (kind === 0x1) {
      const size = 2 ** low;
      // 8-byte integers are signed; 16-byte ones only occur for large unsigned values.
      if (size === 8 && at + 9 <= buf.length) return Number(buf.readBigInt64BE(at + 1));
      return uint(at + 1, size);
    }
    if (kind === 0x2 || kind === 0x3) {
      const size = 2 ** low;
      if (at + 1 + size > buf.length || (size !== 4 && size !== 8)) throw new Error("malformed binary property list");
      const real = size === 4 ? buf.readFloatBE(at + 1) : buf.readDoubleBE(at + 1);
      return kind === 0x2 ? real : new Date((real + APPLE_EPOCH) * 1000);
    }
    if (kind === 0x8) return uint(at + 1, low + 1);

    let length = low;
    let body = at + 1;
    if (low === 0x0f) {
      const size = 2 ** (uint(at + 1, 1) & 0x0f);
      length = uint(at + 2, size);
      body = at + 2 + size;
    }
    const bytes = (n: number): Buffer => {
      if (body + n > buf.length) throw new Error("malformed binary property list");
      return buf.subarray(body, body + n);
    };
    switch (kind) {
      case 0x4:
        return Buffer.from(bytes(length));
      case 0x5:
        return bytes(length).toString("latin1");
      case 0x6:
        return Buffer.from(bytes(length * 2)).swap16().toString("utf16le");
      case 0xa:
      case 0xc: {
        bytes(length * refSize);
        const out: PlistValue[] = [];
        for (let i = 0; i < length; i++) out.push(read(uint(body + i * refSize, refSize), depth + 1));
        return out;
      }
      case 0xd: {
        bytes(length * 2 * refSize);
        const out = newDict();
        for (let i = 0; i < length; i++) {
          const key = read(uint(body + i * refSize, refSize), depth + 1);
          if (typeof key === "string") out[key] = read(uint(body + (length + i) * refSize, refSize), depth + 1);
        }
        return out;
      }
      default:
        throw new Error("malformed binary property list");
    }
  };
  return read(top, 0);
}

// ── XML ────────────────────────────────────────────────────────────────────

const ENTITIES: Record<string, string> = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };

function unescape(text: string): string {
  return text.replace(/<!\[CDATA\[([\s\S]*?)\]\]>|&(#x[0-9a-f]+|#\d+|\w+);/gi, (whole, cdata: string | undefined, entity: string | undefined) => {
    if (cdata !== undefined) return cdata;
    if (!entity!.startsWith("#")) return ENTITIES[entity!] ?? whole;
    const code = /^#x/i.test(entity!) ? parseInt(entity!.slice(2), 16) : parseInt(entity!.slice(1), 10);
    return code <= 0x10ffff ? String.fromCodePoint(code) : whole;
  });
}

function parseXml(source: string): PlistValue {
  // Comments first: they may hold tags. CDATA is handled with the text it is part of.
  const text = source.replace(/<!--[\s\S]*?-->/g, "");
  const tag = /<(\/?)([A-Za-z]+)(?:\s[^>]*?)?(\/?)>/g;
  const budget = new Budget();
  const next = () => {
    const m = tag.exec(text);
    if (!m) throw new Error("not a property list");
    return { closing: m[1] === "/", name: m[2], empty: m[3] === "/" };
  };
  type Tag = ReturnType<typeof next>;

  /** Text up to the closing tag of the leaf element just opened. */
  const leaf = (open: Tag): string => {
    if (open.empty) return "";
    const close = `</${open.name}>`;
    let end = text.indexOf(close, tag.lastIndex);
    // A closing tag inside CDATA is text.
    for (let from = tag.lastIndex; end !== -1; ) {
      const cdata = text.indexOf("<![CDATA[", from);
      if (cdata === -1 || cdata > end) break;
      from = text.indexOf("]]>", cdata);
      if (from === -1) break;
      if (from > end) end = text.indexOf(close, from);
    }
    if (end === -1) throw new Error("malformed XML property list");
    const raw = text.slice(tag.lastIndex, end);
    tag.lastIndex = end + close.length;
    return unescape(raw);
  };

  const read = (open: Tag, depth: number): PlistValue => {
    budget.enter(depth);
    if (open.closing) throw new Error("malformed XML property list");
    switch (open.name) {
      case "string":
        return leaf(open);
      case "integer":
      case "real":
        return Number(leaf(open).trim());
      case "true":
      case "false":
        leaf(open);
        return open.name === "true";
      case "date":
        return new Date(leaf(open).trim());
      case "data":
        return Buffer.from(leaf(open), "base64");
      case "array": {
        const out: PlistValue[] = [];
        if (!open.empty) for (let t = next(); !(t.closing && t.name === "array"); t = next()) out.push(read(t, depth + 1));
        return out;
      }
      case "dict": {
        const out = newDict();
        if (open.empty) return out;
        for (let t = next(); !(t.closing && t.name === "dict"); t = next()) {
          if (t.closing || t.name !== "key") throw new Error("malformed XML property list");
          const key = leaf(t);
          out[key] = read(next(), depth + 1);
        }
        return out;
      }
      default:
        throw new Error("malformed XML property list");
    }
  };

  let first = next();
  if (first.name === "plist" && !first.closing) first = next();
  return read(first, 0);
}
