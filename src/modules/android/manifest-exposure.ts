import { findingKit } from "../../core/finding.js";
import { promises as fs } from "node:fs";
import path from "node:path";
import { openZip } from "../../formats/artifact.js";
import { parseAndroidXml } from "../../formats/axml.js";
import { parseProtoXml } from "../../formats/protoxml.js";
import { analyzeManifest, exposedComponents, type ManifestFacts } from "../../formats/manifest.js";
import { emitProtect, inspectTarget, walkSource } from "../../engine/scan.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";

/**
 * Android — manifest exposure.
 *
 * The first thing jadx/apktool show an attacker is the decoded manifest: a
 * `debuggable` flag means any device can attach jdwp and `run-as` into the app
 * sandbox; `allowBackup` lets `adb backup` pull private data; exported
 * components can be driven directly with `adb shell am`. This module reads the
 * manifest — compiled AXML straight out of an APK, protobuf out of an app
 * bundle, or text from a source tree — and reports those concrete exposures.
 */

const ID = "android.manifest-exposure";
const THREATS = ["jadx", "apktool", "adb backup", "run-as", "am start / intent injection"];

/** Manifests we should ignore in a source tree (tests, debug overlays). */
const IGNORED_PATH = /[\\/](androidTest|test|debug)[\\/]/;

/** An app bundle has one manifest per module ("base", then dynamic features). */
const BUNDLE_MANIFEST = /^([^/]+)\/manifest\/AndroidManifest\.xml$/;

interface LoadedManifest {
  where: string;
  facts: ManifestFacts;
  /** A dynamic feature's manifest: it adds components but doesn't set app-wide flags. */
  partial?: boolean;
}

async function loadManifests(target: Target): Promise<LoadedManifest[] | Finding> {
  const t = await inspectTarget(target.path);
  if (!t.exists) return kit.targetMissing(target.path);
  const { kind } = t;

  if (kind === "source-dir") {
    const files = (await walkSource(target.path, { extensions: new Set([".xml"]) })).filter(
      (f) => path.basename(f) === "AndroidManifest.xml" && !IGNORED_PATH.test(f),
    );
    const out: LoadedManifest[] = [];
    for (const f of files) {
      const buf = await fs.readFile(f).catch(() => null);
      if (!buf) continue;
      out.push({ where: path.relative(target.path, f), facts: analyzeManifest(parseAndroidXml(buf)) });
    }
    return out;
  }

  if (kind === "apk" || kind === "zip") {
    const zip = await openZip(target.path);
    const buf = await zip.read("AndroidManifest.xml");
    if (buf) {
      return [{ where: "AndroidManifest.xml (compiled)", facts: analyzeManifest(parseAndroidXml(buf)) }];
    }
    const bundled: LoadedManifest[] = [];
    for (const entry of zip.entries) {
      const module = BUNDLE_MANIFEST.exec(entry.name)?.[1];
      const bytes = module ? await zip.readEntry(entry) : null;
      if (!bytes) continue;
      const facts = analyzeManifest(parseProtoXml(bytes));
      // Google Play merges feature modules into the base one, whose <application> decides the app-wide flags.
      const partial = module !== "base";
      bundled.push({ where: `${entry.name} (app bundle)`, facts, partial });
    }
    if (bundled.length) return bundled;
  }
  return kit.notice(
    "no-manifest",
    "No AndroidManifest.xml found",
    "Point ARE at an Android source tree or a built .apk/.aab.",
  );
}

const kit = findingKit(ID, "android", THREATS);

const HARDENED_MANIFEST = `<!-- manifest-hardening.xml — emitted by ARE.
     Merge these attributes into the <application> element of your release
     AndroidManifest.xml (or set them via manifestPlaceholders per build type). -->
<application
    android:debuggable="false"
    android:allowBackup="false"
    android:fullBackupContent="false"
    android:dataExtractionRules="@xml/data_extraction_rules"
    android:usesCleartextTraffic="false"
    android:networkSecurityConfig="@xml/network_security_config">

    <!-- Every component that does not need to be started by other apps: -->
    <activity android:name=".internal.SomeActivity" android:exported="false" />

    <!-- Components that MUST be reachable should require a signature permission: -->
    <service
        android:name=".sync.SyncService"
        android:exported="true"
        android:permission="com.example.permission.INTERNAL" />
</application>

<!-- Declare the permission with protectionLevel="signature" so only apps signed
     with your key can hold it: -->
<permission
    android:name="com.example.permission.INTERNAL"
    android:protectionLevel="signature" />
`;

const NETWORK_SECURITY_CONFIG = `<?xml version="1.0" encoding="utf-8"?>
<!-- res/xml/network_security_config.xml — emitted by ARE.
     Disallows cleartext and (optionally) pins your API's certificate keys so a
     MITM proxy with a user-installed CA cannot read traffic. Replace the pins
     with SHA-256 SPKI hashes of your real keys, and ALWAYS include a backup pin. -->
<network-security-config>
    <base-config cleartextTrafficPermitted="false" />
    <domain-config cleartextTrafficPermitted="false">
        <domain includeSubdomains="true">api.example.com</domain>
        <pin-set expiration="2027-12-31">
            <pin digest="SHA-256">REPLACE_WITH_PRIMARY_SPKI_SHA256_BASE64=</pin>
            <pin digest="SHA-256">REPLACE_WITH_BACKUP_SPKI_SHA256_BASE64=</pin>
        </pin-set>
    </domain-config>
</network-security-config>
`;

export const androidManifestExposure: DefenseModule = {
  id: ID,
  name: "Android manifest exposure",
  platform: "android",
  description:
    "Reads the AndroidManifest of an APK, app bundle or source tree for debuggable, allowBackup, cleartext traffic and exported components.",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    return target.platform === "android";
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const loaded = await loadManifests(target);
    if (!Array.isArray(loaded)) return [loaded];
    if (loaded.length === 0) {
      return [kit.notice("no-manifest", "No AndroidManifest.xml found", "No non-test AndroidManifest.xml was found in the source tree.")];
    }

    const findings: Finding[] = [];
    const where = (pred: (f: ManifestFacts) => boolean) =>
      loaded.filter((m) => !m.partial && pred(m.facts)).map((m) => m.where);

    const debuggable = where((f) => f.debuggable === true);
    if (debuggable.length) {
      findings.push(
        kit.make({
          suffix: "debuggable",
          title: "android:debuggable is enabled",
          severity: "critical",
          description:
            "The application is marked debuggable. On ANY device, an attacker can attach a Java debugger over JDWP, use `run-as` to read the app's private files, and inject code — no root required.",
          evidence: debuggable,
          remediation:
            "Remove android:debuggable from the manifest and let the build type control it (release builds are non-debuggable by default).",
        }),
      );
    }

    const backupOn = where((f) => f.allowBackup === true);
    const backupDefault = where((f) => f.allowBackup === undefined);
    if (backupOn.length || backupDefault.length) {
      findings.push(
        kit.make({
          suffix: "allow-backup",
          title: backupOn.length ? "android:allowBackup is enabled" : "android:allowBackup not set (defaults to enabled)",
          severity: backupOn.length ? "medium" : "low",
          description:
            "Backups are allowed, so `adb backup` (older targets) or device-transfer can copy the app's private data — tokens, databases, shared preferences — off the device for offline analysis.",
          evidence: [...backupOn, ...backupDefault],
          remediation:
            'Set android:allowBackup="false" (and dataExtractionRules / fullBackupContent to exclude secrets) on <application>.',
        }),
      );
    }

    const cleartext = where((f) => f.usesCleartextTraffic === true);
    if (cleartext.length) {
      findings.push(
        kit.make({
          suffix: "cleartext",
          title: "Cleartext HTTP traffic allowed",
          severity: "medium",
          description:
            "android:usesCleartextTraffic is true, so the app may send plain HTTP that any proxy on the network path can read and modify — the cheapest way to learn an app's API.",
          threats: [...THREATS, "MITM proxy"],
          evidence: cleartext,
          remediation:
            "Set usesCleartextTraffic=\"false\" and add a network_security_config (optionally with certificate pinning).",
        }),
      );
    }

    const exposed = [
      ...new Set(loaded.flatMap((m) => exposedComponents(m.facts).map((c) => `${c.kind} ${c.name}${c.exported === undefined ? " (implicit)" : ""}`))),
    ];
    if (exposed.length) {
      findings.push(
        kit.make({
          suffix: "exported-components",
          title: `${exposed.length} exported component(s) without a permission`,
          severity: "medium",
          description:
            "These components can be started by any app or by `adb shell am` with attacker-chosen extras. Unless they are meant to be public entry points, each one is an attack surface for intent injection and for driving internal flows directly.",
          evidence: exposed.slice(0, 25),
          remediation:
            'Set android:exported="false" on everything that does not need to be reachable, and guard the rest with a signature-level android:permission.',
        }),
      );
    }

    if (findings.length === 0) {
      findings.push(
        kit.make({
          suffix: "ok",
          title: "Manifest has no obvious exposure",
          severity: "info",
          description:
            "Not debuggable, backups disabled, no cleartext opt-in and no unguarded exported components were found.",
          evidence: loaded.map((m) => m.where),
        }),
      );
    }
    return findings;
  },

  protect: emitProtect(ID, {
    subdir: ["android", "manifest-exposure"],
    files: {
      "manifest-hardening.xml": HARDENED_MANIFEST,
      "network_security_config.xml": NETWORK_SECURITY_CONFIG,
    },
    summary:
      "Emitted hardened <application> attributes and a network_security_config with certificate pinning.",
    manualSteps: [
      "Merge manifest-hardening.xml attributes into your release <application>; mark internal components exported=\"false\".",
      "Copy network_security_config.xml to res/xml/ and replace the pins with your real SPKI hashes (keep a backup pin).",
      "Re-run `are diagnose <app.apk>` on the built APK to confirm.",
    ],
  }),
};
