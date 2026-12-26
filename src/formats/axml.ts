/**
 * Android XML reader.
 *
 * `AndroidManifest.xml` inside an APK is *compiled* Android binary XML (AXML),
 * not text. jadx/apktool decode it in one step, so an attacker sees every
 * exported component and every debug flag. To judge that exposure from a built
 * APK we need to read it too. This module turns either compiled AXML or a plain
 * text manifest (from a source tree) into the same flat stream of element
 * events, so the manifest analysis is written once.
 */

export type XmlValue = string | number | boolean;

export interface XmlElementEvent {
  type: "start" | "end";
  /** Local tag name, e.g. "application", "activity". */
  tag: string;
  /** Attributes keyed by *local* name (namespace prefix stripped). */
  attrs: Record<string, XmlValue>;
}

// ── compiled AXML ──────────────────────────────────────────────────────────

const RES_STRING_POOL_TYPE = 0x0001;
const RES_XML_TYPE = 0x0003;
const RES_XML_START_ELEMENT_TYPE = 0x0102;
const RES_XML_END_ELEMENT_TYPE = 0x0103;
const RES_XML_RESOURCE_MAP_TYPE = 0x0180;
const UTF8_FLAG = 1 << 8;

/** Value types from Res_value. */
const TYPE_REFERENCE = 0x01;
const TYPE_STRING = 0x03;
const TYPE_INT_DEC = 0x10;
const TYPE_INT_HEX = 0x11;
const TYPE_INT_BOOLEAN = 0x12;

/**
 * Well-known android:* attribute resource IDs. aapt2 usually keeps attribute
 * names in the string pool, but obfuscated/optimised APKs may blank them — the
 * resource ID is then the only reliable key.
 */
export const ATTR_BY_RES_ID: Record<number, string> = {
  0x01010003: "name",
  0x01010006: "permission",
  0x0101000f: "debuggable",
  0x01010010: "exported",
  0x01010280: "allowBackup",
  0x010104ec: "usesCleartextTraffic",
  0x01010527: "networkSecurityConfig",
  0x0101020c: "minSdkVersion",
  0x01010270: "targetSdkVersion",
  0x01010024: "value",
};

/** True if the buffer starts with an AXML header. */
export function isAxml(buf: Buffer): boolean {
  return buf.length >= 8 && buf.readUInt16LE(0) === RES_XML_TYPE;
}

function readStringPool(buf: Buffer, off: number): string[] {
  const headerSize = buf.readUInt16LE(off + 2);
  const stringCount = buf.readUInt32LE(off + 8);
  const flags = buf.readUInt32LE(off + 16);
  const stringsStart = buf.readUInt32LE(off + 20);
  const utf8 = (flags & UTF8_FLAG) !== 0;
  const offsetsBase = off + headerSize;
  const dataBase = off + stringsStart;
  const out: string[] = [];
  for (let i = 0; i < stringCount; i++) {
    const rel = buf.readUInt32LE(offsetsBase + i * 4);
    let p = dataBase + rel;
    try {
      if (utf8) {
        // utf16 length (1-2 bytes), then utf8 byte length (1-2 bytes).
        let n = buf[p++];
        if (n & 0x80) p++;
        let len = buf[p++];
        if (len & 0x80) len = ((len & 0x7f) << 8) | buf[p++];
        out.push(buf.toString("utf8", p, p + len));
      } else {
        let len = buf.readUInt16LE(p);
        p += 2;
        if (len & 0x8000) {
          len = ((len & 0x7fff) << 16) | buf.readUInt16LE(p);
          p += 2;
        }
        out.push(buf.toString("utf16le", p, p + len * 2));
      }
    } catch {
      out.push("");
    }
  }
  return out;
}

/** Parse compiled Android binary XML into element events. */
export function parseAxml(buf: Buffer): XmlElementEvent[] {
  if (!isAxml(buf)) throw new Error("not an Android binary XML document");
  const events: XmlElementEvent[] = [];
  let strings: string[] = [];
  let resIds: number[] = [];

  const headerSize = buf.readUInt16LE(2);
  let p = headerSize;
  while (p + 8 <= buf.length) {
    const type = buf.readUInt16LE(p);
    const chunkHeaderSize = buf.readUInt16LE(p + 2);
    const size = buf.readUInt32LE(p + 4);
    if (size < 8 || p + size > buf.length) break;

    if (type === RES_STRING_POOL_TYPE) {
      strings = readStringPool(buf, p);
    } else if (type === RES_XML_RESOURCE_MAP_TYPE) {
      const n = (size - chunkHeaderSize) / 4;
      resIds = [];
      for (let i = 0; i < n; i++) resIds.push(buf.readUInt32LE(p + chunkHeaderSize + i * 4));
    } else if (type === RES_XML_START_ELEMENT_TYPE) {
      const ext = p + chunkHeaderSize;
      const nameIdx = buf.readUInt32LE(ext + 4);
      const attrStart = buf.readUInt16LE(ext + 8);
      const attrSize = buf.readUInt16LE(ext + 10);
      const attrCount = buf.readUInt16LE(ext + 12);
      const attrs: Record<string, XmlValue> = {};
      for (let i = 0; i < attrCount; i++) {
        const a = ext + attrStart + i * attrSize;
        const attrNameIdx = buf.readUInt32LE(a + 4);
        const rawIdx = buf.readInt32LE(a + 8);
        const dataType = buf[a + 15];
        const data = buf.readUInt32LE(a + 16);
        let name = strings[attrNameIdx] ?? "";
        if (!name && attrNameIdx < resIds.length) name = ATTR_BY_RES_ID[resIds[attrNameIdx]] ?? "";
        if (!name) continue;
        let value: XmlValue;
        if (dataType === TYPE_INT_BOOLEAN) value = data !== 0;
        else if (dataType === TYPE_STRING) value = strings[data] ?? "";
        else if (dataType === TYPE_INT_DEC || dataType === TYPE_INT_HEX) value = data | 0;
        else if (dataType === TYPE_REFERENCE) value = `@0x${data.toString(16)}`;
        else if (rawIdx >= 0) value = strings[rawIdx] ?? "";
        else value = data;
        attrs[name] = value;
      }
      events.push({ type: "start", tag: strings[nameIdx] ?? "", attrs });
    } else if (type === RES_XML_END_ELEMENT_TYPE) {
      const ext = p + chunkHeaderSize;
      events.push({ type: "end", tag: strings[buf.readUInt32LE(ext + 4)] ?? "", attrs: {} });
    }
    p += size;
  }
  return events;
}

// ── text XML ───────────────────────────────────────────────────────────────

/** "true"/"false" as booleans; anything else as it is. */
export function coerceXmlValue(v: string): XmlValue {
  if (v === "true") return true;
  if (v === "false") return false;
  return v;
}

/**
 * Tokenise a text XML document into element events. Deliberately small: it
 * handles the shapes manifests actually use (attributes in double or single
 * quotes, self-closing tags, comments, processing instructions).
 */
export function parseTextXml(text: string): XmlElementEvent[] {
  const events: XmlElementEvent[] = [];
  const clean = text.replace(/<!--[\s\S]*?-->/g, "").replace(/<\?[\s\S]*?\?>/g, "");
  const tagRe = /<(\/?)([\w.:-]+)((?:\s+[\w.:-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>/g;
  const attrRe = /([\w.:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m: RegExpExecArray | null;
  while ((m = tagRe.exec(clean))) {
    const [, closing, rawTag, rawAttrs, selfClosing] = m;
    const tag = rawTag.includes(":") ? rawTag.split(":").pop()! : rawTag;
    if (closing) {
      events.push({ type: "end", tag, attrs: {} });
      continue;
    }
    const attrs: Record<string, XmlValue> = {};
    let a: RegExpExecArray | null;
    attrRe.lastIndex = 0;
    while ((a = attrRe.exec(rawAttrs))) {
      const key = a[1].includes(":") ? a[1].split(":").pop()! : a[1];
      attrs[key] = coerceXmlValue(a[2] ?? a[3] ?? "");
    }
    events.push({ type: "start", tag, attrs });
    if (selfClosing) events.push({ type: "end", tag, attrs: {} });
  }
  return events;
}

/** Parse either form, choosing by content. */
export function parseAndroidXml(buf: Buffer): XmlElementEvent[] {
  return isAxml(buf) ? parseAxml(buf) : parseTextXml(buf.toString("utf8"));
}
