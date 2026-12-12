/**
 * Native binary facts.
 *
 * Ghidra / IDA / Hopper (REA's native engines) start from the same place every
 * time: the binary's headers. Whether symbols were stripped decides how readable
 * the decompilation is; PIE/NX/canaries/RELRO decide how cheaply a found bug or
 * patch point can be exploited; code signatures and entitlements decide whether
 * a debugger can attach. This module reads those facts straight from ELF,
 * Mach-O (incl. fat/universal) and PE headers — no external tools.
 */

export type BinaryFormat = "elf" | "macho" | "pe";

export interface BinaryFacts {
  format: BinaryFormat;
  /** e.g. "arm64", "x86_64", "x86". */
  arch?: string;
  /** Executable vs shared library, where knowable. */
  isLibrary?: boolean;
  /** Position-independent (ASLR-capable). */
  pie?: boolean;
  /** Non-executable stack/data (NX / DEP). */
  nx?: boolean;
  /** Stack-protector references present. */
  canary?: boolean;
  /** ELF: "full" | "partial" | "none". */
  relro?: "full" | "partial" | "none";
  /** Symbol table stripped of local/debug symbols. */
  stripped?: boolean;
  /** Mach-O: LC_CODE_SIGNATURE present. PE: Authenticode present. */
  signed?: boolean;
  /** Mach-O: FairPlay-encrypted (App Store build). */
  encrypted?: boolean;
  /** Mach-O: embedded entitlements XML, if any. */
  entitlements?: string;
  /** PE: Control Flow Guard. */
  cfg?: boolean;
  /** PE: has a CLR header — a managed (.NET) assembly. */
  dotnet?: boolean;
  /** PE: leaked build path of a PDB. */
  pdbPath?: string;
}

function has(buf: Buffer, needle: string): boolean {
  return buf.indexOf(needle, 0, "latin1") !== -1;
}

// ── ELF ────────────────────────────────────────────────────────────────────

const ELF_MACHINES: Record<number, string> = { 3: "x86", 40: "arm", 62: "x86_64", 183: "arm64" };

export function elfFacts(buf: Buffer): BinaryFacts {
  const is64 = buf[4] === 2;
  const le = buf[5] !== 2;
  const u16 = (o: number) => (le ? buf.readUInt16LE(o) : buf.readUInt16BE(o));
  const u32 = (o: number) => (le ? buf.readUInt32LE(o) : buf.readUInt32BE(o));
  const uN = (o: number) =>
    is64 ? Number(le ? buf.readBigUInt64LE(o) : buf.readBigUInt64BE(o)) : u32(o);

  const eType = u16(16);
  const machine = u16(18);
  const phoff = uN(is64 ? 32 : 28);
  const shoff = uN(is64 ? 40 : 32);
  const phentsize = u16(is64 ? 54 : 42);
  const phnum = u16(is64 ? 56 : 44);
  const shentsize = u16(is64 ? 58 : 46);
  const shnum = u16(is64 ? 60 : 48);
  const shstrndx = u16(is64 ? 62 : 50);

  let nx: boolean | undefined;
  let relro: BinaryFacts["relro"] = "none";
  let bindNow = false;
  let isLibrary = eType === 3;
  for (let i = 0; i < phnum; i++) {
    const ph = phoff + i * phentsize;
    if (ph + phentsize > buf.length) break;
    const pType = u32(ph);
    const pFlags = is64 ? u32(ph + 4) : u32(ph + 24);
    if (pType === 0x6474e551) nx = (pFlags & 1) === 0; // PT_GNU_STACK without PF_X
    if (pType === 0x6474e552) relro = "partial"; // PT_GNU_RELRO
    if (pType === 3) isLibrary = false; // PT_INTERP → executable
    if (pType === 2) {
      // PT_DYNAMIC: look for BIND_NOW.
      const off = uN(ph + (is64 ? 8 : 4));
      const size = uN(ph + (is64 ? 32 : 16));
      const ent = is64 ? 16 : 8;
      for (let d = off; d + ent <= Math.min(buf.length, off + size); d += ent) {
        const tag = uN(d);
        const val = uN(d + (is64 ? 8 : 4));
        if (tag === 0) break;
        if (tag === 24) bindNow = true; // DT_BIND_NOW
        if (tag === 30 && (val & 0x8) !== 0) bindNow = true; // DT_FLAGS & DF_BIND_NOW
        if (tag === 0x6ffffffb && (val & 0x1) !== 0) bindNow = true; // DT_FLAGS_1 & DF_1_NOW
      }
    }
  }
  if (relro === "partial" && bindNow) relro = "full";

  // Stripped = no .symtab section.
  let stripped = true;
  const strSh = shoff + shstrndx * shentsize;
  if (shoff > 0 && strSh + shentsize <= buf.length) {
    const strOff = uN(strSh + (is64 ? 24 : 16));
    for (let i = 0; i < shnum; i++) {
      const sh = shoff + i * shentsize;
      if (sh + shentsize > buf.length) break;
      const nameOff = u32(sh);
      const end = buf.indexOf(0, strOff + nameOff);
      const name = buf.toString("latin1", strOff + nameOff, end === -1 ? strOff + nameOff : end);
      if (name === ".symtab") {
        stripped = false;
        break;
      }
    }
  }

  return {
    format: "elf",
    arch: ELF_MACHINES[machine] ?? `machine-${machine}`,
    isLibrary,
    pie: eType === 3,
    nx,
    canary: has(buf, "__stack_chk_fail") || has(buf, "__stack_chk_guard"),
    relro,
    stripped,
  };
}

// ── Mach-O ─────────────────────────────────────────────────────────────────

const MH_PIE = 0x200000;
const MH_ALLOW_STACK_EXECUTION = 0x20000;
const MH_DYLIB = 0x6;
const CPU_ARM64 = 0x0100000c;
const CPU_X86_64 = 0x01000007;

/** Pick a thin Mach-O slice out of a fat binary (prefer arm64). */
function machoSlice(buf: Buffer): Buffer {
  const magic = buf.readUInt32BE(0);
  if (magic !== 0xcafebabe && magic !== 0xcafebabf) return buf;
  const n = buf.readUInt32BE(4);
  // Java class files share 0xcafebabe; their "count" is a version, typically > 40.
  if (n === 0 || n > 30) return buf;
  const wide = magic === 0xcafebabf;
  const entry = wide ? 32 : 20;
  let chosen: { off: number; size: number } | null = null;
  for (let i = 0; i < n; i++) {
    const e = 8 + i * entry;
    const cpu = buf.readUInt32BE(e);
    const off = wide ? Number(buf.readBigUInt64BE(e + 8)) : buf.readUInt32BE(e + 8);
    const size = wide ? Number(buf.readBigUInt64BE(e + 16)) : buf.readUInt32BE(e + 12);
    if (!chosen || cpu === CPU_ARM64) chosen = { off, size };
    if (cpu === CPU_ARM64) break;
  }
  if (!chosen || chosen.off + chosen.size > buf.length) return buf;
  return buf.subarray(chosen.off, chosen.off + chosen.size);
}

export function machoFacts(input: Buffer): BinaryFacts {
  const buf = machoSlice(input);
  const magic = buf.readUInt32LE(0);
  const is64 = magic === 0xfeedfacf;
  const cpu = buf.readUInt32LE(4);
  const filetype = buf.readUInt32LE(12);
  const ncmds = buf.readUInt32LE(16);
  const flags = buf.readUInt32LE(24);

  const facts: BinaryFacts = {
    format: "macho",
    arch: cpu === CPU_ARM64 ? "arm64" : cpu === CPU_X86_64 ? "x86_64" : `cpu-${cpu.toString(16)}`,
    isLibrary: filetype === MH_DYLIB,
    pie: (flags & MH_PIE) !== 0 || filetype === MH_DYLIB,
    nx: (flags & MH_ALLOW_STACK_EXECUTION) === 0,
    canary: has(buf, "___stack_chk_fail") || has(buf, "___stack_chk_guard"),
    signed: false,
    encrypted: false,
  };

  let p = is64 ? 32 : 28;
  for (let i = 0; i < ncmds && p + 8 <= buf.length; i++) {
    const cmd = buf.readUInt32LE(p);
    const size = buf.readUInt32LE(p + 4);
    if (size < 8) break;
    if (cmd === 0xb) {
      // LC_DYSYMTAB: nlocalsym == 0 → local/debug symbols stripped.
      facts.stripped = buf.readUInt32LE(p + 12) === 0;
    } else if (cmd === 0x1d) {
      // LC_CODE_SIGNATURE
      facts.signed = true;
      const dataoff = buf.readUInt32LE(p + 8);
      const datasize = buf.readUInt32LE(p + 12);
      facts.entitlements = readEntitlements(buf, dataoff, datasize);
    } else if (cmd === 0x21 || cmd === 0x2c) {
      // LC_ENCRYPTION_INFO(_64): cryptid != 0 → FairPlay-encrypted.
      facts.encrypted = buf.readUInt32LE(p + 16) !== 0;
    }
    p += size;
  }
  return facts;
}

/** Pull the entitlements XML blob out of a code-signature SuperBlob. */
function readEntitlements(buf: Buffer, off: number, size: number): string | undefined {
  if (off + 12 > buf.length || buf.readUInt32BE(off) !== 0xfade0cc0) return undefined;
  const count = buf.readUInt32BE(off + 8);
  for (let i = 0; i < count; i++) {
    const idx = off + 12 + i * 8;
    if (idx + 8 > buf.length || idx + 8 > off + size) break;
    const blobOff = off + buf.readUInt32BE(idx + 4);
    if (blobOff + 8 > buf.length) continue;
    if (buf.readUInt32BE(blobOff) === 0xfade7171) {
      const len = buf.readUInt32BE(blobOff + 4);
      return buf.toString("utf8", blobOff + 8, Math.min(buf.length, blobOff + len));
    }
  }
  return undefined;
}

// ── PE ─────────────────────────────────────────────────────────────────────

const PE_MACHINES: Record<number, string> = { 0x14c: "x86", 0x8664: "x86_64", 0xaa64: "arm64" };

export function peFacts(buf: Buffer): BinaryFacts {
  const lfanew = buf.readUInt32LE(0x3c);
  if (lfanew + 24 > buf.length || buf.readUInt32LE(lfanew) !== 0x00004550) {
    throw new Error("invalid PE header");
  }
  const machine = buf.readUInt16LE(lfanew + 4);
  const characteristics = buf.readUInt16LE(lfanew + 22);
  const opt = lfanew + 24;
  const magic = buf.readUInt16LE(opt);
  const is64 = magic === 0x20b;
  const dllChar = buf.readUInt16LE(opt + 70);
  const dirBase = opt + (is64 ? 112 : 96);
  const nDirs = buf.readUInt32LE(opt + (is64 ? 108 : 92));
  const dir = (i: number) =>
    i < nDirs && dirBase + i * 8 + 8 <= buf.length
      ? { va: buf.readUInt32LE(dirBase + i * 8), size: buf.readUInt32LE(dirBase + i * 8 + 4) }
      : { va: 0, size: 0 };

  const pdb = /[A-Za-z]:\\[^\0\n\r"]{1,200}?\.pdb/.exec(buf.toString("latin1"));
  return {
    format: "pe",
    arch: PE_MACHINES[machine] ?? `machine-${machine.toString(16)}`,
    isLibrary: (characteristics & 0x2000) !== 0,
    pie: (dllChar & 0x40) !== 0, // DYNAMIC_BASE (ASLR)
    nx: (dllChar & 0x100) !== 0, // NX_COMPAT (DEP)
    cfg: (dllChar & 0x4000) !== 0, // GUARD_CF
    signed: dir(4).size > 0, // certificate table (Authenticode)
    dotnet: dir(14).va !== 0, // CLR runtime header
    canary: has(buf, "__security_cookie") || has(buf, "__security_check_cookie"),
    pdbPath: pdb?.[0],
  };
}

// ── dispatch ───────────────────────────────────────────────────────────────

/** Identify the native format of a buffer by its magic bytes. */
export function binaryFormat(buf: Buffer): BinaryFormat | null {
  if (buf.length < 64) return null;
  if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) return "elf";
  if (buf[0] === 0x4d && buf[1] === 0x5a) return "pe";
  const le = buf.readUInt32LE(0);
  const be = buf.readUInt32BE(0);
  if (le === 0xfeedface || le === 0xfeedfacf) return "macho";
  if ((be === 0xcafebabe || be === 0xcafebabf) && buf.readUInt32BE(4) > 0 && buf.readUInt32BE(4) <= 30) {
    return "macho";
  }
  return null;
}

/** Read facts for any supported native binary; null if not a native binary. */
export function binaryFacts(buf: Buffer): BinaryFacts | null {
  const fmt = binaryFormat(buf);
  try {
    if (fmt === "elf") return elfFacts(buf);
    if (fmt === "macho") return machoFacts(buf);
    if (fmt === "pe") return peFacts(buf);
  } catch {
    return null;
  }
  return null;
}
