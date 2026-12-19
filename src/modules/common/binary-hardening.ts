import { findingKit, plural } from "../../core/finding.js";
import { promises as fs } from "node:fs";
import path from "node:path";
import { isNativeKind, isZipKind, loadArtifact, openZip } from "../../formats/artifact.js";
import { binaryFacts, binaryFormat, type BinaryFacts } from "../../formats/binfacts.js";
import { emitFiles, inspectTarget, loadFirmware, rootfsFiles, walkSource } from "../../engine/scan.js";
import { recommend } from "../../toolbelt/index.js";
import { NATIVE_PLATFORMS, type DefenseModule, type Finding, type ProtectOptions, type ProtectResult, type Severity, type Target } from "../../core/types.js";

/**
 * Common — native binary hardening.
 *
 * Reads the headers of every native binary in the target (the .so files inside
 * an APK, the Mach-O executables/frameworks inside an IPA, a PE/Mach-O/ELF
 * directly, the ELFs of a firmware image's carved rootfs, or binaries found in
 * a build directory) and reports the facts an
 * attacker's first `checksec`/Ghidra pass would: unstripped symbols, missing
 * PIE/NX/canaries/RELRO/CFG, absent code signatures, debug entitlements and
 * leaked PDB paths.
 */

const ID = "common.binary-hardening";
const THREATS = ["Ghidra", "IDA", "Hopper", "checksec", "binary patching", "memory corruption"];
const MAX_BINARIES = 200;
const MAX_BINARY_BYTES = 256 * 1024 * 1024;

interface NamedFacts {
  name: string;
  facts: BinaryFacts;
}

async function collectBinaries(target: Target): Promise<NamedFacts[] | null> {
  const t = await inspectTarget(target.path);
  if (!t.exists) return null;
  const { kind } = t;
  const out: NamedFacts[] = [];
  const add = (name: string, buf: Buffer) => {
    const facts = binaryFacts(buf);
    if (facts) out.push({ name, facts });
  };

  if (kind === "source-dir") {
    const files = await walkSource(target.path, { allFiles: true, maxFiles: 20000 });
    for (const f of files) {
      if (out.length >= MAX_BINARIES) break;
      const fst = await fs.stat(f).catch(() => null);
      if (!fst || fst.size < 64 || fst.size > MAX_BINARY_BYTES) continue;
      const fh = await fs.open(f, "r").catch(() => null);
      if (!fh) continue;
      const head = Buffer.alloc(64);
      await fh.read(head, 0, 64, 0);
      await fh.close();
      if (!binaryFormat(head)) continue;
      // Skip Java class files that share the fat-Mach-O magic.
      if (f.endsWith(".class")) continue;
      add(path.relative(target.path, f), await fs.readFile(f));
    }
    return out;
  }

  if (isZipKind(kind)) {
    const zip = await openZip(target.path);
    for (const e of zip.entries) {
      if (out.length >= MAX_BINARIES) break;
      const isLib = /(^|\/)libs?\/[^/]+\/[^/]+\.so$/.test(e.name); // lib/ (APK), libs/ (HAP)
      const isAppBinary =
        /^Payload\/([^/]+)\.app\/\1$/.test(e.name) ||
        /\.framework\/[^/.]+$/.test(e.name) ||
        /\.dylib$/.test(e.name);
      if (!isLib && !isAppBinary) continue;
      if (e.uncompressedSize > MAX_BINARY_BYTES) continue;
      const buf = await zip.readEntry(e);
      if (buf) add(e.name, buf);
    }
    return out;
  }

  if (isNativeKind(kind)) {
    add(path.basename(target.path), await loadArtifact(target.path));
  }
  if (kind === "firmware") {
    // Executables and libraries of the carved SquashFS/CramFS rootfs.
    for (const f of rootfsFiles(await loadFirmware(target.path))) {
      if (out.length >= MAX_BINARIES) break;
      if (f.entry.size < 64 || f.entry.size > MAX_BINARY_BYTES) continue;
      const buf = f.entry.read();
      if (buf && binaryFormat(buf)) add(f.name, buf);
    }
  }
  return out;
}

interface Rule {
  suffix: string;
  title: string;
  severity: Severity;
  description: string;
  remediation: string;
  test: (f: BinaryFacts) => boolean;
}

const RULES: Rule[] = [
  {
    suffix: "no-pie",
    title: "Executable without PIE/ASLR",
    severity: "high",
    description:
      "The binary loads at a fixed address. Any memory-corruption bug or patch point becomes trivially reliable to exploit, and static addresses from the disassembler apply verbatim at runtime.",
    remediation: "Build position-independent: -fPIE -pie (clang/gcc), /DYNAMICBASE (MSVC).",
    test: (f) => f.pie === false && !(f.format !== "pe" && f.isLibrary),
  },
  {
    suffix: "no-nx",
    title: "Executable stack / no DEP",
    severity: "high",
    description:
      "Stack or data is executable, so injected bytes can run directly — the classic shellcode path.",
    remediation: "Link with -Wl,-z,noexecstack (ELF) / /NXCOMPAT (MSVC); do not set MH_ALLOW_STACK_EXECUTION.",
    test: (f) => f.nx === false,
  },
  {
    suffix: "no-canary",
    title: "No stack canary references",
    severity: "medium",
    description:
      "No stack-protector symbols were found, suggesting the code was built without -fstack-protector, making stack overflows straightforward to exploit.",
    remediation: "Compile with -fstack-protector-strong (clang/gcc) or /GS (MSVC).",
    test: (f) => f.canary === false && !f.dotnet,
  },
  {
    suffix: "relro",
    title: "Missing full RELRO",
    severity: "low",
    description:
      "The GOT stays writable after startup (no full RELRO), so a write primitive can redirect library calls — and hooking frameworks can rewrite it with no protection fault.",
    remediation: "Link with -Wl,-z,relro,-z,now.",
    test: (f) => f.format === "elf" && f.relro !== "full",
  },
  {
    suffix: "symbols",
    title: "Symbols not stripped",
    severity: "low",
    description:
      "The binary ships with its local/debug symbol table, so Ghidra/IDA/Hopper recover function names and the decompilation reads close to source.",
    remediation: "Strip release binaries (strip / -s, STRIP_STYLE = all, keep separate debug symbols for crash reports).",
    test: (f) => f.stripped === false,
  },
  {
    suffix: "unsigned-macho",
    title: "Mach-O without a code signature",
    severity: "medium",
    description:
      "No LC_CODE_SIGNATURE: the binary can be modified without invalidating anything, and on macOS it cannot use the Hardened Runtime.",
    remediation: "Sign with codesign (Developer ID / distribution) and enable the Hardened Runtime.",
    test: (f) => f.format === "macho" && f.signed === false,
  },
  {
    suffix: "get-task-allow",
    title: "Debug entitlement (get-task-allow) in signed binary",
    severity: "high",
    description:
      "The embedded entitlements grant get-task-allow, letting any debugger attach and read/write process memory. This belongs only in development builds.",
    remediation: "Sign the release build with a distribution profile / entitlements without get-task-allow.",
    test: (f) => !!f.entitlements && /get-task-allow<\/key>\s*<true\s*\/>/.test(f.entitlements),
  },
  {
    suffix: "no-cfg",
    title: "Control Flow Guard disabled",
    severity: "low",
    description: "The PE was built without CFG, so indirect-call hijacking is not mitigated.",
    remediation: "Build with /guard:cf (compiler and linker).",
    test: (f) => f.format === "pe" && !f.dotnet && f.cfg === false,
  },
  {
    suffix: "unsigned-pe",
    title: "PE without an Authenticode signature",
    severity: "low",
    description:
      "The executable is unsigned, so a patched copy is indistinguishable from yours to users and to SmartScreen.",
    remediation: "Sign releases with signtool and a code-signing certificate.",
    test: (f) => f.format === "pe" && f.signed === false,
  },
  {
    suffix: "pdb-path",
    title: "Build path / PDB reference leaked",
    severity: "low",
    description:
      "The binary embeds the path of its PDB, revealing build-machine layout and project names, and telling an analyst exactly which symbol file to look for.",
    remediation: "Use /PDBALTPATH:%_PDB% (or /DEBUG:NONE) for release builds.",
    test: (f) => !!f.pdbPath,
  },
];

const label = (b: NamedFacts) => `${b.name} [${b.facts.format}${b.facts.arch ? `/${b.facts.arch}` : ""}]`;

const BUILD_FLAGS = `# Native hardening build flags (emitted by ARE)

Turn these on for **release** builds. They are cheap, standard, and close the
gaps \`are diagnose\` reports under common.binary-hardening.

## Android NDK (CMake)
\`\`\`cmake
target_compile_options(native-lib PRIVATE -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fvisibility=hidden)
target_link_options(native-lib PRIVATE -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,--gc-sections -s)
\`\`\`
AGP strips .so files for release by default; do not add them to \`keepDebugSymbols\`.

## Xcode (iOS / macOS)
\`\`\`
DEPLOYMENT_POSTPROCESSING = YES
STRIP_INSTALLED_PRODUCT   = YES
STRIP_STYLE               = all
ENABLE_HARDENED_RUNTIME   = YES        // macOS
OTHER_CFLAGS              = -fstack-protector-strong
CODE_SIGN_ENTITLEMENTS    = <release entitlements without get-task-allow>
\`\`\`

## MSVC (Windows)
\`\`\`
cl   /GS /guard:cf /O2 ...
link /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /guard:cf /PDBALTPATH:%_PDB% ...
signtool sign /fd SHA256 /tr <timestamp-url> /td SHA256 app.exe
\`\`\`

## Linux / generic clang-gcc
\`\`\`
-fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now -Wl,-z,noexecstack
\`\`\`

## Beyond flags
Flags harden against exploitation; they do not slow down reading the code.
For that, add an obfuscator: ${recommend("kagura")}
`;

export const commonBinaryHardening: DefenseModule = {
  id: ID,
  name: "Native binary hardening",
  platform: "common",
  description:
    "Reads ELF/Mach-O/PE headers (including every binary in a firmware rootfs) for stripped symbols, PIE, NX, canaries, RELRO, CFG, code signatures and debug entitlements.",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    return NATIVE_PLATFORMS.has(target.platform) || target.platform === "embedded";
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const kit = findingKit(ID, target.platform, THREATS);
    const binaries = await collectBinaries(target);
    if (binaries === null) return [kit.targetMissing(target.path)];
    if (binaries.length === 0) {
      return [
        kit.info(
          "no-binaries",
          "No native binaries found",
          "No ELF/Mach-O/PE binaries were found. Point ARE at a built artifact (.apk/.ipa/.hap/.exe/.so, a Linux firmware image) or a build output directory to check binary hardening.",
        ),
      ];
    }

    const findings: Finding[] = [];
    for (const rule of RULES) {
      const hits = binaries.filter((b) => rule.test(b.facts));
      if (hits.length === 0) continue;
      findings.push(
        kit.make({
          suffix: rule.suffix,
          title: `${rule.title} (${hits.length}/${binaries.length} binaries)`,
          severity: rule.severity,
          description: rule.description,
          evidence: hits.slice(0, 20).map(label),
          remediation: `${rule.remediation} (\`are protect --module ${ID}\` emits a flags guide.)`,
        }),
      );
    }

    const managed = binaries.filter((b) => b.facts.dotnet);
    if (managed.length) {
      findings.push(
        kit.make({
          suffix: "dotnet",
          title: "Managed (.NET) assemblies detected",
          severity: "info",
          description:
            "These PEs are .NET assemblies; their CIL decompiles to near-source C#. See windows.dotnet-obfuscation-check for obfuscation status.",
          threats: ["dnSpy", "ILSpy"],
          evidence: managed.slice(0, 20).map(label),
        }),
      );
    }

    if (findings.length === 0) {
      findings.push(
        kit.info(
          "ok",
          `${plural(binaries.length, "native binary", "native binaries")} look hardened`,
          "No missing PIE/NX/canary/RELRO, unstripped symbols or debug entitlements were found.",
          binaries.slice(0, 20).map(label),
        ),
      );
    }
    return findings;
  },

  async protect(_target: Target, options: ProtectOptions): Promise<ProtectResult> {
    const written = await emitFiles(options, ["common", "binary-hardening"], {
      "BUILD-FLAGS.md": BUILD_FLAGS,
    });
    return {
      moduleId: ID,
      summary: "Emitted per-toolchain release hardening flags (NDK, Xcode, MSVC, clang/gcc).",
      written,
      manualSteps: [
        "Apply the flags for your toolchain to release builds only.",
        "Rebuild and re-run `are diagnose` on the artifact to confirm each issue is gone.",
      ],
    };
  },
};
