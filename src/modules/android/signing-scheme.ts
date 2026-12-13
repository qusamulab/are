import { promises as fs } from "node:fs";
import { detectKind, openZip } from "../../formats/artifact.js";
import { signingSchemes } from "../../formats/apk.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";

/**
 * Android — APK signing scheme.
 *
 * Repackaging (apktool → patch → re-sign) is the core Android cracking loop.
 * Signature schemes v2+ sign the whole file, so any byte-level tamper breaks
 * verification; an APK signed *only* with v1 (JAR signing) relies on per-entry
 * digests and is exposed to the "Janus" class of attacks on old Android
 * versions. v3 adds key rotation. This module reads the APK Signing Block
 * directly from a built APK and reports which schemes are present.
 */

const ID = "android.signing-scheme";
const THREATS = ["apktool repackage", "Janus (CVE-2017-13156)", "resign", "tamper"];

export const androidSigningScheme: DefenseModule = {
  id: ID,
  name: "Android APK signing scheme",
  platform: "android",
  description:
    "Reads the APK Signing Block of a built APK and flags unsigned or v1-only (JAR) signing.",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    return target.platform === "android";
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const st = await fs.stat(target.path).catch(() => null);
    const kind = st ? await detectKind(target.path, st.isDirectory()) : "unknown";
    if (kind !== "apk" && kind !== "zip") {
      return [
        {
          id: `${ID}.needs-apk`,
          title: "Signing scheme is checked on a built APK",
          platform: "android",
          severity: "info",
          description:
            "Point ARE at a signed release .apk to verify its signature schemes (source trees carry no signature).",
          threats: THREATS,
        },
      ];
    }
    const zip = await openZip(target.path);
    if (zip.entries.some((e) => e.name === "base/manifest/AndroidManifest.xml")) {
      return [
        {
          id: `${ID}.aab`,
          title: "App bundle: Play re-signs delivered APKs",
          platform: "android",
          severity: "info",
          description:
            "An .aab is signed with your upload key; Google Play generates and signs the APKs users install (v2+/v3). Check a device-delivered APK if you need to confirm.",
          threats: THREATS,
        },
      ];
    }

    const s = signingSchemes(zip);
    const present = [
      s.v1 && "v1 (JAR)",
      s.v2 && "v2",
      s.v3 && "v3",
      s.v31 && "v3.1",
    ].filter(Boolean) as string[];

    if (present.length === 0) {
      return [
        {
          id: `${ID}.unsigned`,
          title: "APK is unsigned",
          platform: "android",
          severity: "high",
          description:
            "No signature was found. An unsigned APK cannot be installed as-is, and nothing binds the code to your identity — anyone can modify and sign it.",
          threats: THREATS,
          remediation: "Sign release builds with apksigner using v2 and v3 schemes.",
        },
      ];
    }
    if (!s.v2 && !s.v3 && !s.v31) {
      return [
        {
          id: `${ID}.v1-only`,
          title: "APK is signed with v1 (JAR) only",
          platform: "android",
          severity: "medium",
          description:
            "Only JAR signing is present. It does not protect the whole file and is affected by Janus-style attacks on older Android versions, letting a modified APK keep a valid-looking signature.",
          threats: THREATS,
          evidence: present,
          remediation:
            "Enable v2 and v3 signing (enableV2Signing/enableV3Signing in signingConfigs, or apksigner --v2-signing-enabled true --v3-signing-enabled true).",
        },
      ];
    }
    return [
      {
        id: `${ID}.ok`,
        title: "APK uses whole-file signing",
        platform: "android",
        severity: "info",
        description: s.v3 || s.v31
          ? "v2+ whole-file signing with v3 key rotation support is present."
          : "v2 whole-file signing is present. Consider adding v3 for signing-key rotation.",
        threats: THREATS,
        evidence: present,
      },
    ];
  },
};
