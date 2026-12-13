import { emitFiles, guardTarget, scanSource } from "../../engine/scan.js";
import { tool } from "../../toolbelt/index.js";
import { NATIVE_PLATFORMS } from "../../core/types.js";
import type {
  DefenseModule,
  Finding,
  ProtectOptions,
  ProtectResult,
  Target,
} from "../../core/types.js";

/**
 * Common — Kagura native obfuscation (external tool integration).
 *
 * ARE's own modules emit single-purpose checks. For real static-analysis
 * resistance on native code you want an obfuscator; Kagura is an LLVM pass
 * plugin (string encryption, CFG flattening, bogus control flow, per-value
 * masking, anti-debug, startup checksums) covering iOS / Android / macOS /
 * Windows / Wasm. This module checks whether Kagura is already wired into the
 * build and, on `protect`, emits a ready-to-tune kagura.json policy plus wiring
 * notes. It is the defensive counterpart to the native decompilers REA drives.
 */

const KG = tool("kagura")!;
const THREATS = KG.counters;

const KAGURA_JSON = `{
  "profile": "BALANCED",
  "passes": {
    "str": true,
    "str-aes": false,
    "fla": true,
    "bcf": true,
    "mvo": true,
    "ci": false,
    "anti-debug": true,
    "tamper": true
  },
  "tuning": {
    "bcf_prob": 40,
    "seed": 12345
  }
}
`;

const README = `# Kagura integration (emitted by ARE)

Kagura is an LLVM pass plugin for native code obfuscation & anti-tamper.
Repo: ${KG.repo}
Docs: https://qusamulab.github.io/kagura

## What the emitted kagura.json turns on (BALANCED)
- str         string encryption (defeats \`strings\` / IDA import scraping)
- fla + bcf   control-flow flattening + bogus control flow (unreadable decompiler output)
- mvo         per-store/load value masking (resists memory editors)
- anti-debug  runtime hook & breakpoint detection
- tamper      startup function checksums (detects binary patching)

Raise protection by switching \`profile\` to AGGRESSIVE, enabling \`str-aes\` and
\`ci\` (runtime-resolved call thunks), and increasing \`bcf_prob\`. Expect larger
size / slower code — tune per hot path. See the Passes and Configuration docs.

## Build wiring
Use the Kagura compiler driver with a matching upstream LLVM 17–22 toolchain:

\`\`\`bash
export LLVM_PREFIX=/path/to/llvm
kagura --config-check kagura.json
kagura -kagura-config=kagura.json -O1 your_file.c -o your_file
\`\`\`

For Xcode / Gradle / Unity / Unreal / CMake / Bazel / SPM integration (via
\`-fpass-plugin\`), follow the Integration guide. On Windows (MSVC-targeted LLVM
ships with plugins off) the passes link into \`kagura-opt\` and run over IR.

> Client-side obfuscation raises the attacker's cost; it never makes code
> un-reversible. Keep authoritative trust decisions on the server.
`;

function wiredIndicators(): string[] {
  return ["kagura.json", "-fpass-plugin", "kagura-config", "kagura-opt", "kagura_config", "Protected<"];
}

export const kaguraObfuscation: DefenseModule = {
  id: "common.kagura-obfuscation",
  name: "Kagura native obfuscation",
  platform: "common",
  description:
    "Checks for (and wires in) Kagura — an LLVM obfuscation & anti-tamper pass plugin for native code.",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    // Native-code platforms (incl. embedded C/C++); web/managed targets have their own modules.
    return NATIVE_PLATFORMS.has(target.platform) || target.platform === "embedded";
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const guard = await guardTarget(
      target,
      this.id,
      "common",
      THREATS,
      "Point ARE at the source directory of your native project.",
    );
    if (guard) return [guard];

    const scan = await scanSource(target.path, wiredIndicators());
    if (scan.matched.length > 0) {
      return [
        {
          id: `${this.id}.present`,
          title: "Kagura obfuscation appears wired in",
          platform: "common",
          severity: "info",
          description:
            "Found references to a Kagura configuration / pass plugin. Verify the passes run on your release build and that the chosen profile matches the sensitivity of the code.",
          threats: THREATS,
          evidence: scan.matched.slice(0, 20),
        },
      ];
    }

    return [
      {
        id: `${this.id}.missing`,
        title: "No native obfuscator wired in",
        platform: "common",
        severity: "medium",
        description:
          "No Kagura (or similar obfuscator) configuration was found. Native code built straight from clang/swiftc decompiles cleanly in Ghidra/IDA/Hopper. An LLVM obfuscation pass is the single biggest static-analysis cost increase for native targets.",
        threats: THREATS,
        evidence: [`scanned ${scan.filesScanned} source file(s), 0 matched`],
        remediation: `Run \`are protect --module ${this.id}\` to emit a kagura.json, then wire Kagura into your build (${KG.repo}).`,
      },
    ];
  },

  async protect(_target: Target, options: ProtectOptions): Promise<ProtectResult> {
    const written = await emitFiles(options, ["common", "kagura"], {
      "kagura.json": KAGURA_JSON,
      "README.md": README,
    });
    return {
      moduleId: this.id,
      summary:
        "Emitted a Kagura BALANCED policy (kagura.json) and wiring notes for native obfuscation & anti-tamper.",
      written,
      manualSteps: [
        `Install Kagura and a matching LLVM 17–22 toolchain: ${KG.repo}`,
        "Validate the policy: `kagura --config-check kagura.json`, then build with `-kagura-config=kagura.json`.",
        "Wire the pass plugin into your Xcode/Gradle/CMake build (see the Integration docs) and confirm it runs on release.",
        "Tune the profile (BALANCED → AGGRESSIVE) and per-pass flags against your performance budget for hot paths.",
      ],
    };
  },
};
