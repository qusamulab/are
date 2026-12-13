import { extractStrings } from "./artifact.js";
import { peFacts } from "./binfacts.js";

/** Marker strings left in assemblies by common .NET protectors. */
export const DOTNET_PROTECTOR_MARKERS = [
  "ConfusedByAttribute",
  "ConfuserEx",
  "Obfuscar",
  "DotfuscatorAttribute",
  "SmartAssembly",
  "BabelObfuscatorAttribute",
  "Eazfuscator",
  ".NET Reactor",
  "DNGuard",
  "Agile.NET",
  "ObfuscatedByGoliath",
];

export interface AssemblyFacts {
  /** Has a CLR header — a managed assembly. */
  managed: boolean;
  /** Protector markers found in the file. */
  protectors: string[];
}

/** Inspect a PE buffer for a CLR header and known protector signatures. */
export function inspectAssembly(buf: Buffer): AssemblyFacts {
  let managed = false;
  try {
    managed = peFacts(buf).dotnet === true;
  } catch {
    /* not a valid PE */
  }
  if (!managed) return { managed: false, protectors: [] };
  const text = extractStrings(buf);
  return { managed: true, protectors: DOTNET_PROTECTOR_MARKERS.filter((m) => text.includes(m)) };
}
