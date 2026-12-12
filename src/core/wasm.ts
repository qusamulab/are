/**
 * WebAssembly section reader.
 *
 * A `.wasm` binary is trivially disassembled (wasm2wat, Ghidra's wasm loader,
 * browser DevTools). What decides how readable the result is are its *custom
 * sections*: a `name` section restores function/local names, and DWARF
 * (`.debug_*`) sections restore source paths, types and variables.
 */

export interface WasmSection {
  id: number;
  /** Custom-section name (id 0 only). */
  name?: string;
  size: number;
}

export function isWasm(buf: Buffer): boolean {
  return buf.length >= 8 && buf.readUInt32BE(0) === 0x0061736d && buf.readUInt32LE(4) === 1;
}

/** Decode an unsigned LEB128 (u32). Returns [value, nextOffset] or null if truncated/overlong. */
function leb(buf: Buffer, off: number): [number, number] | null {
  let result = 0;
  let shift = 0;
  for (let i = 0; i < 5; i++) {
    if (off + i >= buf.length) return null;
    const b = buf[off + i];
    result += (b & 0x7f) * 2 ** shift;
    if ((b & 0x80) === 0) return [result, off + i + 1];
    shift += 7;
  }
  return null;
}

/** Parse the section table. Stops at the first malformed section. */
export function parseWasmSections(buf: Buffer): WasmSection[] {
  if (!isWasm(buf)) return [];
  const out: WasmSection[] = [];
  let p = 8;
  while (p < buf.length) {
    const id = buf[p++];
    const sz = leb(buf, p);
    if (!sz) break;
    const [size, bodyStart] = sz;
    const end = bodyStart + size;
    if (end > buf.length) break;
    const section: WasmSection = { id, size };
    if (id === 0) {
      const nl = leb(buf, bodyStart);
      if (nl && nl[1] + nl[0] <= end) section.name = buf.toString("utf8", nl[1], nl[1] + nl[0]);
    }
    out.push(section);
    p = end;
  }
  return out;
}

export interface WasmDebugFacts {
  /** `name` section: function and local names. */
  hasNames: boolean;
  /** DWARF sections (.debug_info, .debug_line, …). */
  hasDwarf: boolean;
  /** `sourceMappingURL` custom section. */
  sourceMapUrl: boolean;
  /** `external_debug_info`: points to a separate .dwp/.debug file. */
  externalDebug: boolean;
  sections: number;
}

export function wasmDebugFacts(buf: Buffer): WasmDebugFacts | null {
  if (!isWasm(buf)) return null;
  const sections = parseWasmSections(buf);
  const names = sections.filter((s) => s.id === 0).map((s) => s.name ?? "");
  return {
    hasNames: names.includes("name"),
    hasDwarf: names.some((n) => n.startsWith(".debug_")),
    sourceMapUrl: names.includes("sourceMappingURL"),
    externalDebug: names.includes("external_debug_info"),
    sections: sections.length,
  };
}
