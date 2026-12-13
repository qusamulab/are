import { findMembers, listMembers } from "../../engine/members.js";
import { wasmDebugFacts } from "../../formats/wasm.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";

/**
 * Web — WebAssembly exposure.
 *
 * Moving logic into WebAssembly is a common attempt to hide it from DevTools.
 * It only helps if the module is stripped: a `name` custom section restores
 * function and local names, DWARF sections (`.debug_*`) restore source file
 * paths, types and variables, and a `sourceMappingURL` section points straight
 * at a map. This module reads the section table of every `.wasm` it can find.
 */

const ID = "web.wasm-exposure";
const THREATS = ["wasm2wat", "wasm-decompile", "Ghidra wasm loader", "DevTools Sources", "DWARF debugging"];

export const webWasmExposure: DefenseModule = {
  id: ID,
  name: "WebAssembly exposure",
  platform: "web",
  description:
    "Reads .wasm section tables for shipped function names, DWARF debug info and source-map pointers.",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    return target.platform === "web";
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const listing = await listMembers(target.path);
    if (!listing) {
      return [{ id: `${ID}.target-missing`, title: "Target path not found", platform: "web", severity: "info", description: `Could not read target at ${target.path}.`, threats: THREATS }];
    }
    const wasms = findMembers(listing, /\.wasm$/i);
    if (wasms.length === 0) return []; // no WebAssembly: nothing to say

    const dwarf: string[] = [];
    const names: string[] = [];
    const mapped: string[] = [];
    const stripped: string[] = [];
    for (const m of wasms.slice(0, 100)) {
      const buf = await m.read();
      const f = buf ? wasmDebugFacts(buf) : null;
      if (!f) continue;
      if (f.hasDwarf || f.externalDebug) dwarf.push(m.name);
      else if (f.hasNames) names.push(m.name);
      else stripped.push(m.name);
      if (f.sourceMapUrl) mapped.push(m.name);
    }

    const findings: Finding[] = [];
    if (dwarf.length) {
      findings.push({
        id: `${ID}.dwarf`,
        title: `WebAssembly ships DWARF debug info (${dwarf.length})`,
        platform: "web",
        severity: "high",
        description:
          "DWARF sections restore source file paths, types, struct layouts and variable names; Chrome DevTools can step through the original C/C++/Rust source with the right extension.",
        threats: THREATS,
        evidence: dwarf.slice(0, 10),
        remediation: "Strip debug info for release (wasm-strip, `wasm-opt -g` off, Emscripten without -g, Rust `strip = true`). Keep a separate debug build privately.",
      });
    }
    if (names.length) {
      findings.push({
        id: `${ID}.names`,
        title: `WebAssembly ships function names (${names.length})`,
        platform: "web",
        severity: "medium",
        description:
          'The `name` custom section is present, so disassemblers and DevTools show real function and local names instead of "func_123".',
        threats: THREATS,
        evidence: names.slice(0, 10),
        remediation: "Remove the name section (wasm-strip, `wasm-opt --strip-debug`, Emscripten without --profiling-funcs).",
      });
    }
    if (mapped.length) {
      findings.push({
        id: `${ID}.source-map`,
        title: `WebAssembly points at a source map (${mapped.length})`,
        platform: "web",
        severity: "medium",
        description: "A sourceMappingURL section directs tools to a map that can restore the original source locations.",
        threats: THREATS,
        evidence: mapped.slice(0, 10),
        remediation: "Remove the sourceMappingURL section and do not deploy the .wasm.map.",
      });
    }
    if (findings.length === 0 && stripped.length) {
      findings.push({
        id: `${ID}.stripped`,
        title: `WebAssembly modules are stripped (${stripped.length})`,
        platform: "web",
        severity: "info",
        description:
          "No name, DWARF or source-map sections. The code is still disassemblable (wasm2wat/Ghidra) — stripping removes names, not logic — so don't treat Wasm as a place to hide secrets.",
        threats: THREATS,
        evidence: stripped.slice(0, 10),
      });
    }
    return findings;
  },
};
