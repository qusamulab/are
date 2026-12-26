import { ATTR_BY_RES_ID, coerceXmlValue, type XmlElementEvent, type XmlValue } from "./axml.js";

/**
 * Protobuf XML reader, for the manifests and resources in an Android App Bundle.
 *
 * An `.aab` holds the output of `aapt2 link --proto-format`: the same tree as
 * compiled AXML, but as `aapt.pb.XmlNode` messages (AOSP
 * frameworks/base/tools/aapt2/Resources.proto). It is turned into the same
 * element events as the other two encodings, so the manifest analysis doesn't
 * care which one it was given. Unknown fields are skipped, as protobuf intends.
 */

const MAX_DEPTH = 100;

interface Field {
  number: number;
  /** Varint and fixed-width fields. */
  int: bigint;
  /** Length-delimited fields; empty otherwise. */
  bytes: Buffer;
}

function* fields(buf: Buffer): Generator<Field> {
  let at = 0;
  const varint = (): bigint => {
    let value = 0n;
    for (let shift = 0n; shift < 70n; shift += 7n) {
      if (at >= buf.length) break;
      const byte = buf[at++];
      value |= BigInt(byte & 0x7f) << shift;
      if (!(byte & 0x80)) return value;
    }
    throw new Error("malformed protobuf XML");
  };
  const take = (length: number): Buffer => {
    if (length > buf.length - at) throw new Error("malformed protobuf XML");
    at += length;
    return buf.subarray(at - length, at);
  };
  while (at < buf.length) {
    const key = Number(varint());
    const field: Field = { number: Math.floor(key / 8), int: 0n, bytes: Buffer.alloc(0) };
    switch (key % 8) {
      case 0:
        field.int = varint();
        break;
      case 1:
        field.int = take(8).readBigUInt64LE();
        break;
      case 2:
        field.bytes = take(Number(varint()));
        break;
      case 5:
        field.int = BigInt(take(4).readUInt32LE());
        break;
      default:
        throw new Error("malformed protobuf XML");
    }
    yield field;
  }
}

/** The typed value of an `Item` message, or undefined for kinds a manifest check has no use for. */
function readItem(item: Buffer): XmlValue | undefined {
  for (const f of fields(item)) {
    if (f.number === 1) {
      // Reference { id = 2, name = 3 }
      let id = 0n;
      let name = "";
      for (const r of fields(f.bytes)) {
        if (r.number === 2) id = r.int;
        else if (r.number === 3) name = r.bytes.toString("utf8");
      }
      return name ? `@${name}` : `@0x${id.toString(16)}`;
    }
    if (f.number === 2 || f.number === 3) {
      // String / RawString { value = 1 }
      for (const s of fields(f.bytes)) if (s.number === 1) return s.bytes.toString("utf8");
      return "";
    }
    if (f.number === 7) {
      // Primitive { int_decimal_value = 6, int_hexadecimal_value = 7, boolean_value = 8 }
      for (const p of fields(f.bytes)) {
        if (p.number === 6 || p.number === 7) return Number(BigInt.asIntN(32, p.int));
        if (p.number === 8) return p.int !== 0n;
      }
    }
  }
  return undefined;
}

function readAttribute(attribute: Buffer, attrs: Record<string, XmlValue>): void {
  let name = "";
  let raw = "";
  let resourceId = 0;
  let compiled: XmlValue | undefined;
  for (const f of fields(attribute)) {
    if (f.number === 2) name = f.bytes.toString("utf8");
    else if (f.number === 3) raw = f.bytes.toString("utf8");
    else if (f.number === 5) resourceId = Number(f.int);
    else if (f.number === 6) compiled = readItem(f.bytes);
  }
  name ||= ATTR_BY_RES_ID[resourceId] ?? "";
  if (name) attrs[name] = compiled ?? coerceXmlValue(raw);
}

function readElement(element: Buffer, events: XmlElementEvent[], depth: number): void {
  if (depth > MAX_DEPTH) throw new Error("protobuf XML is nested too deeply");
  let tag = "";
  const attrs: Record<string, XmlValue> = {};
  const children: Buffer[] = [];
  for (const f of fields(element)) {
    if (f.number === 3) tag = f.bytes.toString("utf8");
    else if (f.number === 4) readAttribute(f.bytes, attrs);
    else if (f.number === 5) children.push(f.bytes);
  }
  events.push({ type: "start", tag, attrs });
  for (const child of children) readNode(child, events, depth + 1);
  events.push({ type: "end", tag, attrs: {} });
}

function readNode(node: Buffer, events: XmlElementEvent[], depth: number): void {
  for (const f of fields(node)) if (f.number === 1) readElement(f.bytes, events, depth);
}

/** Parse an `aapt.pb.XmlNode` document into element events. */
export function parseProtoXml(buf: Buffer): XmlElementEvent[] {
  const events: XmlElementEvent[] = [];
  readNode(buf, events, 0);
  if (!events[0]?.tag) throw new Error("malformed protobuf XML");
  return events;
}
