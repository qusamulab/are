import { promises as fs } from "node:fs";
import path from "node:path";
import { emitFiles, walkSource } from "../../engine/scan.js";
import type {
  DefenseModule,
  Finding,
  ProtectOptions,
  ProtectResult,
  Target,
} from "../../core/types.js";

/**
 * iOS — keychain / local-storage exposure.
 *
 * On a jailbroken device (the analyst's normal setup) every app's sandbox is
 * readable: UserDefaults is a plain plist, and keychain items marked
 * `kSecAttrAccessibleAlways` are readable even while the device is locked. Both
 * are checked in source, line by line, and reported as file:line only — never
 * echoing the code, which may itself contain the value.
 */

const ID = "ios.keychain-exposure";
const THREATS = ["Keychain-Dumper", "objection", "Filza / plist reading", "jailbroken sandbox access"];
const SENSITIVE = /(password|passwd|passcode|token|secret|api[_-]?key|credential|session[_-]?id|pin\b)/i;
const SOURCE_EXT = new Set([".swift", ".m", ".mm", ".h"]);

const GUIDE = `# iOS secret storage (emitted by ARE)

- **Secrets go in the Keychain**, never in UserDefaults/plists/Core Data: they are
  plain files in the sandbox, trivially read on a jailbroken device or from an
  unencrypted backup.
- Use the strictest accessibility that works:
    kSecAttrAccessibleWhenUnlockedThisDeviceOnly       (default choice)
    kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly   (background tasks)
  Avoid kSecAttrAccessibleAlways* (deprecated; readable while locked) and any
  non-ThisDeviceOnly variant for secrets (they migrate to backups).
- For high-value items add \`kSecAttrAccessControl\` with \`.biometryCurrentSet\` /
  \`.userPresence\` so reading requires the user.
- Don't put sensitive text on \`UIPasteboard.general\`: any app can read it (and
  iOS 14+ shows a banner when it does). Use \`.setItems(_:options:)\` with
  \`.localOnly\` and an expiration if you must.
- Prefer short-lived tokens; the server should be able to revoke them.
`;

interface Hit {
  where: string;
}

export const iosKeychainExposure: DefenseModule = {
  id: ID,
  name: "iOS keychain & storage exposure",
  platform: "ios",
  description: "Flags weak keychain accessibility and secrets written to UserDefaults/pasteboard (file:line only).",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    return target.platform === "ios";
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const st = await fs.stat(target.path).catch(() => null);
    if (!st) {
      return [{ id: `${ID}.target-missing`, title: "Target path not found", platform: "ios", severity: "info", description: `Could not read target at ${target.path}.`, threats: THREATS }];
    }
    if (!st.isDirectory()) {
      return [{ id: `${ID}.needs-source`, title: "Point ARE at the source directory", platform: "ios", severity: "info", description: "Storage misuse is checked line by line in Swift/Objective-C source; a built IPA doesn't preserve that.", threats: THREATS }];
    }

    const always: Hit[] = [];
    const defaults: Hit[] = [];
    const pasteboard: Hit[] = [];
    const files = await walkSource(target.path, { extensions: SOURCE_EXT });
    for (const f of files) {
      const text = await fs.readFile(f, "utf8").catch(() => "");
      if (!text) continue;
      const rel = path.relative(target.path, f);
      text.split("\n").forEach((line, i) => {
        const where = `${rel}:${i + 1}`;
        if (/kSecAttrAccessibleAlways/.test(line)) always.push({ where });
        if (/UserDefaults|NSUserDefaults/.test(line) && SENSITIVE.test(line)) defaults.push({ where });
        if (/UIPasteboard\.general|\[UIPasteboard generalPasteboard\]/.test(line) && SENSITIVE.test(line)) pasteboard.push({ where });
      });
    }

    const findings: Finding[] = [];
    if (always.length) {
      findings.push({
        id: `${ID}.accessible-always`,
        title: `Keychain items readable while the device is locked (${always.length})`,
        platform: "ios",
        severity: "high",
        description:
          "kSecAttrAccessibleAlways(ThisDeviceOnly) makes items readable at any time, including before first unlock; it is deprecated precisely because it defeats the keychain's protection.",
        threats: THREATS,
        evidence: always.slice(0, 15).map((h) => h.where),
        remediation: "Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly (or AfterFirstUnlockThisDeviceOnly if background access is required).",
      });
    }
    if (defaults.length) {
      findings.push({
        id: `${ID}.userdefaults-secrets`,
        title: `Secret-looking values stored in UserDefaults (${defaults.length})`,
        platform: "ios",
        severity: "high",
        description:
          "UserDefaults is a plain plist in the app sandbox — readable on a jailbroken device and from unencrypted backups. Lines mentioning passwords/tokens/keys alongside UserDefaults were found.",
        threats: THREATS,
        evidence: defaults.slice(0, 15).map((h) => h.where),
        remediation: "Store secrets in the Keychain with an appropriate accessibility class.",
      });
    }
    if (pasteboard.length) {
      findings.push({
        id: `${ID}.pasteboard`,
        title: `Secret-looking values placed on the pasteboard (${pasteboard.length})`,
        platform: "ios",
        severity: "medium",
        description: "The general pasteboard is readable by other apps. Lines handling passwords/tokens/keys next to UIPasteboard.general were found.",
        threats: THREATS,
        evidence: pasteboard.slice(0, 15).map((h) => h.where),
        remediation: "Avoid copying secrets; if you must, use a local-only pasteboard item with an expiration date.",
      });
    }
    if (findings.length === 0) {
      findings.push({
        id: `${ID}.ok`,
        title: "No weak keychain/storage patterns found",
        platform: "ios",
        severity: "info",
        description:
          "No kSecAttrAccessibleAlways, secret-named UserDefaults writes or pasteboard use was found by line pattern. This can't see values assembled indirectly.",
        threats: THREATS,
        evidence: [`scanned ${files.length} source file(s)`],
      });
    }
    return findings;
  },

  async protect(_target: Target, options: ProtectOptions): Promise<ProtectResult> {
    const written = await emitFiles(options, ["ios", "keychain-exposure"], { "SECURE-STORAGE.md": GUIDE });
    return {
      moduleId: ID,
      summary: "Emitted an iOS secure-storage guide (keychain accessibility, access control, pasteboard).",
      written,
      manualSteps: ["Migrate secrets from UserDefaults to the Keychain and tighten accessibility classes."],
    };
  },
};
