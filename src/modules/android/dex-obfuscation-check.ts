import { promises as fs } from "node:fs";
import path from "node:path";
import { emitFiles, guardTarget, walkSource } from "../../engine/scan.js";
import { detectKind, openZip } from "../../formats/artifact.js";
import { apkClassDescriptors, measureObfuscation } from "../../formats/apk.js";
import { tool } from "../../toolbelt/index.js";
import type {
  DefenseModule,
  Finding,
  ProtectOptions,
  ProtectResult,
  Target,
} from "../../core/types.js";

/**
 * Android — DEX obfuscation check.
 *
 * Tools like jadx/apktool (both REA Android providers) turn an unobfuscated APK
 * back into clean, readable Java. R8/ProGuard shrinking + obfuscation is the
 * single cheapest thing that degrades their output. This module inspects the
 * Gradle build to see whether code shrinking/obfuscation is enabled for release.
 */

const THREATS = ["jadx", "apktool", "dex2jar", "static decompilation"];
const OBFUSCHECK = tool("android-obfuscheck")!;

const WORKFLOW = `# .github/workflows/obfuscation-gate.yml — emitted by ARE.
# Fails the build if R8/ProGuard didn't actually obfuscate enough of the APK.
# Uses android-obfuscheck: ${OBFUSCHECK.repo}
name: obfuscation-gate
on:
  pull_request:
  push:
    branches: [main]
jobs:
  obfuscation-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - name: Install android-obfuscheck
        run: |
          pip install 'android-obfuscheck[ml] @ git+${OBFUSCHECK.repo}'
          pip install apkid
      # TODO: build your release APK/AAB here (gradlew assembleRelease) or download it as an artifact.
      - name: Scan release APK
        run: |
          android-obfuscheck scan app/build/outputs/apk/release/app-release.apk \\
            --min-coverage 0.8 \\
            --require-compiler r8
`;


/** Matches `minifyEnabled true` (Groovy) and `isMinifyEnabled = true` (Kotlin DSL). */
const MINIFY_ENABLED = /\b(?:is)?minifyenabled\s*=?\s*true\b/;
const MINIFY_DISABLED = /\b(?:is)?minifyenabled\s*=?\s*false\b/;

/** Thresholds for measured R8 coverage of in-scope (app) classes. */
const GOOD_COVERAGE = 0.7;
const POOR_COVERAGE = 0.3;

async function diagnoseApk(id: string, apkPath: string): Promise<Finding[]> {
  const zip = await openZip(apkPath);
  const descriptors = await apkClassDescriptors(zip);
  const m = measureObfuscation(descriptors);
  if (m.inScope < 5) {
    return [
      {
        id: `${id}.insufficient-classes`,
        title: "Too few app classes to measure obfuscation",
        platform: "android",
        severity: "info",
        description: `Found ${m.total} class(es) in the DEX files, ${m.inScope} in scope. Nothing meaningful to measure (or the code is packed/encrypted).`,
        threats: THREATS,
      },
    ];
  }
  const pct = (x: number) => `${(x * 100).toFixed(1)}%`;
  const worst = m.byPackage
    .filter((p) => p.classes >= 3)
    .slice(0, 8)
    .map((p) => `${p.pkg}: ${p.obfuscated}/${p.classes} (${pct(p.obfuscated / p.classes)})`);
  const evidence = [`coverage ${pct(m.coverage)} (${m.obfuscated}/${m.inScope} in-scope classes, ${m.total} total)`, ...worst];

  if (m.coverage >= GOOD_COVERAGE) {
    return [
      {
        id: `${id}.measured-ok`,
        title: `R8/ProGuard renamed ${pct(m.coverage)} of app classes`,
        platform: "android",
        severity: "info",
        description:
          "Most in-scope classes carry obfuscated names. Check the least-covered packages below — broad -keep rules often leave whole packages readable.",
        threats: THREATS,
        evidence,
      },
    ];
  }
  const poor = m.coverage < POOR_COVERAGE;
  return [
    {
      id: `${id}.${poor ? "measured-unobfuscated" : "measured-partial"}`,
      title: poor
        ? `Only ${pct(m.coverage)} of app classes are obfuscated`
        : `Obfuscation is partial (${pct(m.coverage)} of app classes)`,
      platform: "android",
      severity: poor ? "high" : "medium",
      description: poor
        ? "Almost every app class keeps its original name, so jadx output reads like source. R8 is either off for this build or neutralised by -keep rules."
        : "A significant share of app classes keep their original names — typically from overly broad -keep rules or library consumer rules.",
      threats: THREATS,
      evidence,
      remediation:
        "Enable minifyEnabled for release, then narrow -keep rules (keep only reflection/serialization entry points). Gate it in CI with android-obfuscheck (`are protect --module android.dex-obfuscation-check`).",
    },
  ];
}

export const androidDexObfuscationCheck: DefenseModule = {
  id: "android.dex-obfuscation-check",
  name: "Android DEX obfuscation check",
  platform: "android",
  description:
    "Checks whether R8/ProGuard code shrinking & obfuscation is enabled for release builds.",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    return target.platform === "android";
  },

  async diagnose(target: Target): Promise<Finding[]> {
    // Built artifact: measure obfuscation directly from the DEX class names.
    const st = await fs.stat(target.path).catch(() => null);
    if (st?.isFile()) {
      const kind = await detectKind(target.path, false);
      if (kind === "apk" || kind === "zip") return diagnoseApk(this.id, target.path);
    }

    const guard = await guardTarget(
      target,
      this.id,
      "android",
      THREATS,
      "Point ARE at the app's source directory (the one containing your Gradle build files).",
    );
    if (guard) return [guard];

    const gradleFiles = (
      await walkSource(target.path, {
        extensions: new Set([".gradle", ".kts"]),
      })
    ).filter((f) => path.basename(f).startsWith("build.gradle"));

    if (gradleFiles.length === 0) {
      return [
        {
          id: `${this.id}.no-gradle`,
          title: "No Gradle build files found",
          platform: "android",
          severity: "info",
          description:
            "Could not find a build.gradle(.kts) to inspect. If this is a non-Gradle project, verify code shrinking/obfuscation another way.",
          threats: THREATS,
        },
      ];
    }

    const enabled: string[] = [];
    const disabled: string[] = [];
    for (const file of gradleFiles) {
      const text = (await fs.readFile(file, "utf8").catch(() => "")).toLowerCase();
      const rel = path.relative(target.path, file);
      if (MINIFY_ENABLED.test(text)) enabled.push(rel);
      else if (MINIFY_DISABLED.test(text)) disabled.push(rel);
    }

    if (enabled.length > 0) {
      return [
        {
          id: `${this.id}.enabled`,
          title: "Code shrinking/obfuscation enabled",
          platform: "android",
          severity: "info",
          description:
            "minifyEnabled is set to true in at least one build type. Verify it applies to your release build, and consider aggressive ProGuard rules plus a string-encryption step for stronger results against jadx/apktool.",
          threats: THREATS,
          evidence: enabled,
        },
      ];
    }

    return [
      {
        id: `${this.id}.disabled`,
        title: "R8/ProGuard obfuscation not enabled",
        platform: "android",
        severity: "high",
        description:
          "No build file enables minifyEnabled. Release APKs ship with original class/method/field names, so jadx/apktool reproduce near-source Java — making static analysis and re-implementation trivial.",
        threats: THREATS,
        evidence:
          disabled.length > 0
            ? [`minifyEnabled false in: ${disabled.join(", ")}`]
            : [`${gradleFiles.length} Gradle file(s) scanned, no minifyEnabled true`],
        remediation:
          "Set minifyEnabled true (and shrinkResources true) on the release buildType, add ProGuard/R8 keep rules, and verify the mapping output is retained. Enforce it in CI with `are protect --module android.dex-obfuscation-check`.",
      },
    ];
  },

  async protect(_target: Target, options: ProtectOptions): Promise<ProtectResult> {
    const written = await emitFiles(options, ["android", "dex-obfuscation-check"], {
      "obfuscation-gate.yml": WORKFLOW,
    });
    return {
      moduleId: this.id,
      summary:
        "Emitted an android-obfuscheck GitHub Actions workflow that fails the build if R8/ProGuard coverage is too low.",
      written,
      manualSteps: [
        "Move obfuscation-gate.yml into .github/workflows/ and fill in the step that builds (or downloads) your release APK/AAB.",
        "Tune --min-coverage to your target and keep --require-compiler r8 so a misconfigured build fails the check.",
        `Docs and per-package reporting: ${OBFUSCHECK.repo}`,
      ],
    };
  },
};
