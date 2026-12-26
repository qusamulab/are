import { findingKit } from "../../core/finding.js";
import { findMembers, listMembers, readText } from "../../engine/members.js";
import { emitProtect } from "../../engine/scan.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";
import { NATIVE_PLATFORMS } from "../../core/types.js";

/**
 * Common — Flutter exposure.
 *
 * A release Flutter app compiles Dart ahead-of-time into `libapp.so` /
 * `App.framework`. Two things decide how readable that is:
 *  - A **debug/JIT** build instead ships the Dart *kernel* (`kernel_blob.bin`)
 *    — the whole program as an IR that decompiles almost to source.
 *  - AOT builds keep class/function names in the snapshot unless built with
 *    `--obfuscate --split-debug-info=<dir>`.
 * Only the first is verifiable from a built artifact; obfuscation is verifiable
 * from the build configuration in a source tree.
 */

const ID = "common.flutter-exposure";
const THREATS = ["reFlutter", "Blutter", "Doldrums", "Frida", "static analysis"];

const GUIDE = `# Flutter hardening (emitted by ARE)

## Build flags (release)
\`\`\`
flutter build apk  --release --obfuscate --split-debug-info=build/symbols
flutter build ipa  --release --obfuscate --split-debug-info=build/symbols
flutter build appbundle --release --obfuscate --split-debug-info=build/symbols
\`\`\`
- \`--obfuscate\` renames classes/functions/fields in the AOT snapshot.
- \`--split-debug-info\` moves symbols out of the binary. **Archive build/symbols**
  (per release) — you need it to de-obfuscate crash stack traces
  (\`flutter symbolize\`). Do not ship it.

## Verify the artifact
- \`are diagnose app.apk\` flags a debug/JIT build (\`kernel_blob.bin\`).
- Confirm release mode: never ship \`flutter run\`/\`--debug\`/\`--profile\` builds.

## Known attack: TLS interception
Flutter's Dart HTTP stack ignores the system proxy and trust store, which is why
tools like reFlutter patch the engine. Pin certificates in Dart too (e.g. a
\`SecurityContext\` with only your CA) and treat pinning as a speed bump.

## Beyond Dart
Native plugin code and platform channels are normal native code — see
common.binary-hardening and common.kagura-obfuscation.
`;

export const commonFlutterExposure: DefenseModule = {
  id: ID,
  name: "Flutter exposure",
  platform: "common",
  description:
    "Detects Flutter apps; flags debug/JIT builds shipping the Dart kernel and missing --obfuscate in the build config.",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    return NATIVE_PLATFORMS.has(target.platform);
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const kit = findingKit(ID, target.platform, THREATS);
    const listing = await listMembers(target.path);
    if (!listing) {
      return [kit.targetMissing(target.path)];
    }
    const findings: Finding[] = [];

    // ── built artifact ────────────────────────────────────────────────────
    const engine = findMembers(listing, /(^|\/)(libflutter\.so|Flutter\.framework\/Flutter|FlutterMacOS\.framework\/FlutterMacOS|flutter_windows\.dll)$/);
    const aot = findMembers(listing, /(^|\/)(libapp\.so|App\.framework\/App)$/);
    const kernel = findMembers(listing, /(^|\/)flutter_assets\/(kernel_blob\.bin|isolate_snapshot_data|vm_snapshot_data)$/);
    const isArtifact = listing.kind !== "source-dir";

    if (isArtifact && (engine.length || aot.length || kernel.length)) {
      if (kernel.length) {
        findings.push(
          kit.make({
            suffix: "debug-build",
            title: "Flutter debug/JIT build: Dart kernel is shipped",
            severity: "high",
            description:
              "flutter_assets contains the Dart kernel snapshot. That is the whole program as a high-level IR, which decompiles to near-source Dart — this is a debug/JIT build, not a release AOT build.",
            evidence: kernel.map((m) => m.name).slice(0, 5),
            remediation:
              "Ship only `flutter build ... --release` output. Debug and profile builds must never reach users.",
          }),
        );
      } else {
        findings.push(
          kit.make({
            suffix: "aot-detected",
            title: "Flutter AOT app: confirm it was built with --obfuscate",
            severity: "low",
            description:
              "A Flutter release app was detected. Whether class and function names in the AOT snapshot are obfuscated can't be proven from the artifact; without --obfuscate they remain recoverable with tools like Blutter. Check the build command (or run `are diagnose` on the source tree).",
            evidence: [...aot, ...engine].map((m) => m.name).slice(0, 5),
            remediation: "Build with `--obfuscate --split-debug-info=<dir>` and archive the symbols privately.",
          }),
        );
      }
    }

    // ── source tree ───────────────────────────────────────────────────────
    if (!isArtifact) {
      const pubspec = findMembers(listing, /^pubspec\.yaml$/)[0];
      if (pubspec && /sdk:\s*flutter/.test(await readText(pubspec))) {
        const buildFiles = findMembers(listing, /(\.(ya?ml|sh|gradle|kts|json|md)|Makefile|Fastfile|Dockerfile)$/i).filter(
          (m) => m.name !== "pubspec.yaml" && !/(^|\/)pubspec\.lock$/.test(m.name),
        );
        let obfuscates = false;
        for (const m of buildFiles) {
          if ((await readText(m)).includes("--obfuscate")) {
            obfuscates = true;
            break;
          }
        }
        findings.push(
          obfuscates
            ? kit.make({
                suffix: "obfuscate-configured",
                title: "Flutter build uses --obfuscate",
                severity: "info",
                description: "A build script or CI file passes --obfuscate. Confirm it is on every release build and that --split-debug-info symbols are archived privately.",
              })
            : kit.make({
                suffix: "no-obfuscate",
                title: "No --obfuscate found in any build script",
                severity: "medium",
                description:
                  "This is a Flutter project, but no CI/build file passes --obfuscate. Without it, class, method and field names stay in the AOT snapshot and tools like Blutter rebuild a readable program structure.",
                evidence: [`scanned ${buildFiles.length} build/CI file(s)`],
                remediation: "Add `--obfuscate --split-debug-info=build/symbols` to release builds. `are protect --module common.flutter-exposure` emits a guide.",
              }),
        );
      }
    }
    return findings;
  },

  protect: emitProtect(ID, {
    subdir: ["common", "flutter-exposure"],
    files: { "FLUTTER-HARDENING.md": GUIDE },
    summary: "Emitted a Flutter hardening guide (obfuscation flags, symbol archiving, TLS pinning).",
    manualSteps: [
      "Add --obfuscate --split-debug-info to every release build command.",
      "Archive build/symbols per release; never ship it.",
    ],
  }),
};
