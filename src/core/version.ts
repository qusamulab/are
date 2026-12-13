import { readFileSync } from "node:fs";

/** Report-format version; bump on any breaking change to the `--json` shape (see docs/json.md). */
export const REPORT_SCHEMA_VERSION = 1;

function readPackage(): { name: string; version: string } {
  // dist/core/version.js and src/core/version.ts are both two levels below the package root.
  try {
    const p = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8"));
    return { name: String(p.name ?? "are"), version: String(p.version ?? "0.0.0") };
  } catch {
    return { name: "are", version: "0.0.0" };
  }
}

export const PACKAGE = readPackage();
export const VERSION = PACKAGE.version;

/** Wrap a report for machine output with the schema version and producing tool. */
export function envelope<T extends object>(report: T): { schemaVersion: number; tool: { name: string; version: string } } & T {
  return { schemaVersion: REPORT_SCHEMA_VERSION, tool: { name: PACKAGE.name, version: VERSION }, ...report };
}
