import { emitFiles, guardTarget, scanSource } from "../../engine/scan.js";
import { tool } from "../../toolbelt/index.js";
import type {
  DefenseModule,
  Finding,
  ProtectOptions,
  ProtectResult,
  Target,
} from "../../core/types.js";

/**
 * Android — APK packing (fuin integration).
 *
 * R8/ProGuard protect names; a packer protects the bytecode itself. fuin takes a
 * finished APK and encrypts its DEX, native libraries and assets with
 * AES-256-GCM, decrypting them in memory at launch, and adds anti-tamper / root
 * / emulator blocking — with no source changes. This is a post-build step, so
 * this module recommends it on `diagnose` and emits a pack recipe on `protect`.
 */

const FUIN = tool("fuin")!;
const THREATS = FUIN.counters;

const SCRIPT = `#!/usr/bin/env bash
# are-pack.sh — emitted by ARE. Packs a release APK with fuin.
# fuin encrypts DEX/.so/assets (AES-256-GCM) and decrypts in memory at launch.
# Repo: ${FUIN.repo}
set -euo pipefail

IN="\${1:?usage: are-pack.sh <app-release.apk> [out.apk]}"
OUT="\${2:-\${IN%.apk}-protected.apk}"

# Requires fuin-pack on PATH (see ${FUIN.repo} for install / Docker usage).
fuin-pack pack "\$IN" "\$OUT" --report

echo "packed: \$OUT"
echo "Now re-sign and zipalign the packed APK before distribution."
`;

const README = `# fuin APK packing (emitted by ARE)

fuin: ${FUIN.summary}
Repo: ${FUIN.repo}

## Where it fits
Run fuin AFTER your normal release build (and after R8/ProGuard). Packing and
name obfuscation are complementary: R8 obfuscates names in the DEX, fuin
encrypts the DEX/.so/assets so they aren't readable at rest at all.

## Steps
1. Build your release APK as usual.
2. Pack it:  \`./are-pack.sh app-release.apk app-protected.apk\`
   (or use the web UI / Docker from the fuin repo).
3. Re-sign and zipalign the packed APK, then verify it installs and runs.
4. Test on a range of devices — in-memory decryption has a startup cost and can
   interact with other hardening; validate before shipping.

> Packing raises the bar against static unpacking and tools like Frida/Xposed,
> but a determined attacker on a rooted device can still dump decrypted memory.
> Keep authoritative trust decisions server-side.
`;

export const androidApkPacking: DefenseModule = {
  id: "android.apk-packing",
  name: "Android APK packing",
  platform: "android",
  description:
    "Recommends (and emits a recipe for) packing the release APK with fuin to encrypt DEX/.so/assets.",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    return target.platform === "android";
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const guard = await guardTarget(
      target,
      this.id,
      "android",
      THREATS,
      "Point ARE at the app's source directory (packing itself runs on the built APK).",
    );
    if (guard) return [guard];

    const scan = await scanSource(target.path, ["fuin", "fuin-pack", "fuin.json"]);
    if (scan.matched.length > 0) {
      return [
        {
          id: `${this.id}.present`,
          title: "APK packing appears configured",
          platform: "android",
          severity: "info",
          description:
            "Found references to fuin. Confirm packing runs on the release pipeline after R8 and that the packed APK is re-signed and tested across devices.",
          threats: THREATS,
          evidence: scan.matched.slice(0, 20),
        },
      ];
    }

    return [
      {
        id: `${this.id}.recommended`,
        title: "Release APK not packed",
        platform: "android",
        severity: "low",
        description:
          "No APK packer was detected. R8 obfuscates names but the DEX bytecode, native libraries and assets still ship in the clear and can be extracted directly with apktool. A packer encrypts them at rest, raising the cost of static unpacking.",
        threats: THREATS,
        evidence: [`scanned ${scan.filesScanned} source file(s), 0 matched`],
        remediation: `Run \`are protect --module ${this.id}\` for a fuin pack recipe (${FUIN.repo}).`,
      },
    ];
  },

  async protect(_target: Target, options: ProtectOptions): Promise<ProtectResult> {
    const written = await emitFiles(options, ["android", "apk-packing"], {
      "are-pack.sh": SCRIPT,
      "README.md": README,
    });
    return {
      moduleId: this.id,
      summary: "Emitted a fuin packing recipe (are-pack.sh) and integration notes.",
      written,
      manualSteps: [
        `Install fuin (CLI or Docker): ${FUIN.repo}`,
        "Pack the release APK AFTER R8: `./are-pack.sh app-release.apk app-protected.apk`.",
        "Re-sign and zipalign the packed APK, then verify install/startup across devices.",
      ],
    };
  },
};
