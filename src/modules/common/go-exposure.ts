import { runtimeModule, readCapped, isNativeBinary, isBinaryCandidate, type FindingInput } from "../kit.js";
import { binaryFacts } from "../../formats/binfacts.js";
import { findMembers, readText } from "../../engine/members.js";

/**
 * Common — Go binary exposure.
 *
 * A Go binary carries `.gopclntab`: every function name with file and line,
 * even when the symbol table is stripped. `-ldflags "-s -w"` removes symbols
 * and DWARF but NOT that table, and without `-trimpath` the absolute build
 * paths (often a home directory and module cache) are embedded. Only a name
 * obfuscator such as garble hides function names.
 */

const ID = "common.go-exposure";
const GO_MARKERS = [Buffer.from("Go buildinf:"), Buffer.from("runtime.gopanic"), Buffer.from(".gopclntab")];
const BUILD_PATH = /(?:\/Users\/[\w.-]+|\/home\/[\w.-]+|[A-Z]:\\Users\\[\w.-]+|\/go\/pkg\/mod)[^\0\s"']{2,80}\.go/g;

const GUIDE = `# Go hardening (emitted by ARE)

\`\`\`
go build -trimpath -ldflags "-s -w" ./cmd/app          # baseline: no symbols, no DWARF, no build paths
garble -literals -tiny build ./cmd/app                   # hides function/package names and encrypts string literals
\`\`\`
- \`-trimpath\` removes absolute build paths (usernames, module cache locations).
- \`-s -w\` strips the symbol table and DWARF, but **function names survive in
  \`.gopclntab\`** — tools like GoReSym and Ghidra's Go support recover them.
- garble (burrowers/garble) renames packages/functions/types and can encrypt
  literals. It is the only step that hides names; it does not stop a debugger.
- Pin the exact garble and Go versions in CI and keep \`garble -debugdir\` output
  private so you can still read your own crash traces.
`;

export const commonGoExposure = runtimeModule({
  id: ID,
  name: "Go binary exposure",
  description: "Detects Go binaries and flags recoverable function names (pclntab), leaked build paths and unstripped symbols.",
  threats: ["GoReSym", "Ghidra", "IDA", "strings", "static analysis"],
  platforms: ["windows", "macos", "android", "ios", "common"],
  guide: { dir: ["common", "go"], file: "GO_HARDENING.md", text: GUIDE, summary: "Emitted a Go hardening guide (-trimpath, -s -w, garble)." },
  async detect(listing) {
    const out: FindingInput[] = [];
    const mod = listing.kind === "source-dir" ? findMembers(listing, /(^|\/)go\.mod$/)[0] : undefined;
    if (mod) {
      const build = findMembers(listing, /(\.(ya?ml|sh|mk|toml)|Makefile|Dockerfile|\.goreleaser\.ya?ml)$/i);
      const text = (await Promise.all(build.map(readText))).join("\n");
      const flags: string[] = [];
      if (!/-trimpath/.test(text)) flags.push("-trimpath");
      if (!/-ldflags[^\n]*-s\b[^\n]*-w\b|-s -w/.test(text)) flags.push("-ldflags \"-s -w\"");
      if (flags.length) {
        out.push({
          suffix: "build-flags-missing",
          title: `Go build config lacks ${flags.join(" and ")}`,
          severity: "medium",
          description: "No build script, Makefile or CI file passes these flags, so release binaries embed build paths and full symbols.",
          remediation: "Build releases with `go build -trimpath -ldflags \"-s -w\"`; add garble to hide names.",
        });
      }
      if (!/garble/.test(text)) {
        out.push({ suffix: "no-garble", title: "No name obfuscation (garble) in the build", severity: "low", description: "Function and package names stay recoverable from .gopclntab even in a stripped binary.", remediation: "Consider `garble build`." });
      }
    }

    for (const m of listing.members.filter((x) => isBinaryCandidate(x.name)).slice(0, 300)) {
      const buf = await readCapped(m);
      if (!buf || !isNativeBinary(buf) || !GO_MARKERS.some((k) => buf.includes(k))) continue;
      const facts = binaryFacts(buf);
      const text = buf.toString("latin1");
      const paths = [...new Set(text.match(BUILD_PATH) ?? [])];
      const mainFuncs = (text.match(/\bmain\.[A-Za-z_][A-Za-z0-9_]*/g) ?? []).length;
      out.push({
        suffix: mainFuncs > 3 ? "names-recoverable" : "go-binary",
        title: mainFuncs > 3 ? `Go binary ${m.name}: function names are recoverable` : `Go binary detected: ${m.name}`,
        severity: mainFuncs > 3 ? "medium" : "low",
        description: mainFuncs > 3
          ? "Readable `main.*` symbols are present. .gopclntab keeps function names and file/line tables even after `-s -w`, so tools like GoReSym rebuild the program's structure."
          : "A Go binary was found, and few readable main.* names remain (possibly garble-obfuscated). Verify the build used -trimpath.",
        evidence: [m.name, `${mainFuncs} main.* symbol reference(s)`],
        remediation: "Build with `garble -literals -tiny build` and `-trimpath`.",
      });
      if (paths.length) {
        out.push({ suffix: "build-path-leak", title: `Go binary ${m.name} leaks absolute build paths`, severity: "medium", description: "Home-directory and module-cache paths are embedded, disclosing usernames, project layout and dependency versions.", evidence: paths.slice(0, 3), remediation: "Build with `-trimpath`." });
      }
      if (facts?.stripped === false) {
        out.push({ suffix: "unstripped", title: `Go binary ${m.name} keeps its symbol table`, severity: "medium", description: "Symbols and DWARF were not stripped.", evidence: [m.name], remediation: "Build with `-ldflags \"-s -w\"`." });
      }
    }
    return out;
  },
});
