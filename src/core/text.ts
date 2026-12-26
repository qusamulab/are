/** Small text helpers shared across layers. */

/** The message of anything thrown (not everything thrown is an `Error`). */
export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** Compile a glob where `*` matches any run of characters and everything else is literal. */
export function globToRegExp(pattern: string, flags = ""): RegExp {
  const literal = pattern.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&"));
  return new RegExp(`^${literal.join(".*")}$`, flags);
}
