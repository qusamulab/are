import { runtimeModule, readCapped, isNativeBinary, isBinaryCandidate, type FindingInput } from "../kit.js";
import { binaryFacts } from "../../formats/binfacts.js";
import { findMembers, readText } from "../../engine/members.js";

/**
 * Common — Rust binary exposure.
 *
 * Rust panics embed the *source path* of every `unwrap`/`expect`/index. In a
 * release build those include `.cargo/registry/src/<index>/<crate>-<version>/`
 * — a free dependency list with exact versions — and, without `--remap-path-prefix`,
 * the developer's home directory. Symbols are mangled but demangle trivially.
 */

const ID = "common.rust-exposure";
const MARKERS = [Buffer.from("rust_panic"), Buffer.from("/rustc/"), Buffer.from("rust_begin_unwind"), Buffer.from("core::panicking")];
const CRATE = /\.cargo\/registry\/src\/[^/]+\/([A-Za-z0-9_-]+-\d+\.\d+\.\d+[\w.+-]*)\//g;
const HOME = /(?:\/Users\/[\w.-]+|\/home\/[\w.-]+|[A-Z]:\\Users\\[\w.-]+)[^\0\s"']{2,60}\.rs/g;

const GUIDE = `# Rust hardening (emitted by ARE)

\`Cargo.toml\`:
\`\`\`toml
[profile.release]
strip = "symbols"     # drop the symbol table
debug = false
panic = "abort"       # smaller unwinding metadata, fewer panic strings
lto = "fat"
codegen-units = 1
opt-level = 3
\`\`\`
Build:
\`\`\`
RUSTFLAGS="--remap-path-prefix=$HOME=~ --remap-path-prefix=$PWD=." cargo build --release
\`\`\`
- \`--remap-path-prefix\` removes your home directory from panic locations.
  Registry paths still reveal crate names and versions: use \`panic = "abort"\`
  plus avoiding \`unwrap/expect\` in shipped paths to shrink them.
- Rust has no mainstream name obfuscator; for sensitive logic combine \`strip\`
  with a native protector (see \`are tools\`) and keep secrets server-side.
`;

export const commonRustExposure = runtimeModule({
  id: ID,
  name: "Rust binary exposure",
  description: "Detects Rust binaries and flags leaked crate/version lists, build paths and unstripped symbols; checks the release profile.",
  threats: ["Ghidra", "IDA", "strings", "cargo-audit style SBOM recovery"],
  platforms: ["windows", "macos", "android", "ios", "harmonyos", "embedded", "common"],
  guide: { dir: ["common", "rust"], file: "RUST_HARDENING.md", text: GUIDE, summary: "Emitted a Rust hardening guide (release profile, path remapping)." },
  async detect(listing) {
    const out: FindingInput[] = [];
    const cargo = listing.kind === "source-dir" ? findMembers(listing, /(^|\/)Cargo\.toml$/)[0] : undefined;
    if (cargo) {
      const text = await readText(cargo);
      const rel = /\[profile\.release\]([\s\S]*?)(?=\n\[|$)/.exec(text)?.[1] ?? "";
      if (!/strip\s*=\s*(true|"symbols"|"debuginfo")/.test(rel)) {
        out.push({ suffix: "no-strip", title: "Cargo release profile does not strip symbols", severity: "medium", description: "`[profile.release]` has no `strip` setting, so release binaries keep symbol names.", remediation: 'Add `strip = "symbols"` to `[profile.release]`.' });
      }
      const build = (await Promise.all(findMembers(listing, /(\.(ya?ml|sh|toml)|Makefile|Dockerfile)$/i).filter((m) => !/Cargo\.(toml|lock)$/.test(m.name)).map(readText))).join("\n");
      if (!/remap-path-prefix/.test(build + text)) {
        out.push({ suffix: "no-path-remap", title: "No --remap-path-prefix in the build", severity: "low", description: "Panic messages will embed absolute source paths from the build machine.", remediation: "Pass `--remap-path-prefix` via RUSTFLAGS (see RUST_HARDENING.md)." });
      }
    }
    for (const m of listing.members.filter((x) => isBinaryCandidate(x.name)).slice(0, 300)) {
      const buf = await readCapped(m);
      if (!buf || !isNativeBinary(buf) || !MARKERS.some((k) => buf.includes(k))) continue;
      const text = buf.toString("latin1");
      const crates = [...new Set([...text.matchAll(CRATE)].map((x) => x[1]))];
      const homes = [...new Set(text.match(HOME) ?? [])];
      out.push({ suffix: "rust-binary", title: `Rust binary detected: ${m.name}`, severity: "info", description: "Rust runtime markers found.", evidence: [m.name] });
      if (crates.length) {
        out.push({ suffix: "crate-list-leak", title: `${m.name} exposes ${crates.length} dependency crate(s) with versions`, severity: crates.length >= 5 ? "medium" : "low", description: "Panic location strings reveal exactly which crates and versions you ship — a ready-made vulnerability-targeting list.", evidence: crates.slice(0, 6), remediation: 'Use `panic = "abort"`, avoid unwrap/expect in shipped paths, and remap paths.' });
      }
      if (homes.length) {
        out.push({ suffix: "build-path-leak", title: `${m.name} leaks build-machine source paths`, severity: "medium", description: "Home-directory paths are embedded in panic locations.", evidence: homes.slice(0, 3), remediation: "Build with `--remap-path-prefix`." });
      }
      if (binaryFacts(buf)?.stripped === false) {
        out.push({ suffix: "unstripped", title: `${m.name} keeps its symbol table`, severity: "medium", description: "Symbols were not stripped.", evidence: [m.name], remediation: 'Set `strip = "symbols"` in the release profile.' });
      }
    }
    return out;
  },
});
