import { findingKit } from "../../core/finding.js";
import { promises as fs } from "node:fs";
import path from "node:path";
import { emitProtect, requireSourceDir, walkSource } from "../../engine/scan.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";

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
const kit = findingKit(ID, "ios", THREATS);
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
    const guard = await requireSourceDir(target, kit, "Storage misuse is checked line by line in Swift/Objective-C source; a built IPA doesn't preserve that.");
    if (guard) return [guard];

    const always: string[] = [];
    const defaults: string[] = [];
    const pasteboard: string[] = [];
    const files = await walkSource(target.path, { extensions: SOURCE_EXT });
    for (const f of files) {
      const text = await fs.readFile(f, "utf8").catch(() => "");
      if (!text) continue;
      const rel = path.relative(target.path, f);
      text.split("\n").forEach((line, i) => {
        const where = `${rel}:${i + 1}`;
        if (/kSecAttrAccessibleAlways/.test(line)) always.push(where);
        if (/UserDefaults|NSUserDefaults/.test(line) && SENSITIVE.test(line)) defaults.push(where);
        if (/UIPasteboard\.general|\[UIPasteboard generalPasteboard\]/.test(line) && SENSITIVE.test(line)) pasteboard.push(where);
      });
    }

    const findings: Finding[] = [];
    if (always.length) {
      findings.push(
        kit.make({
          suffix: "accessible-always",
          title: `Keychain items readable while the device is locked (${always.length})`,
          severity: "high",
          description:
            "kSecAttrAccessibleAlways(ThisDeviceOnly) makes items readable at any time, including before first unlock; it is deprecated precisely because it defeats the keychain's protection.",
          evidence: always.slice(0, 15),
          remediation: "Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly (or AfterFirstUnlockThisDeviceOnly if background access is required).",
        }),
      );
    }
    if (defaults.length) {
      findings.push(
        kit.make({
          suffix: "userdefaults-secrets",
          title: `Secret-looking values stored in UserDefaults (${defaults.length})`,
          severity: "high",
          description:
            "UserDefaults is a plain plist in the app sandbox — readable on a jailbroken device and from unencrypted backups. Lines mentioning passwords/tokens/keys alongside UserDefaults were found.",
          evidence: defaults.slice(0, 15),
          remediation: "Store secrets in the Keychain with an appropriate accessibility class.",
        }),
      );
    }
    if (pasteboard.length) {
      findings.push(
        kit.make({
          suffix: "pasteboard",
          title: `Secret-looking values placed on the pasteboard (${pasteboard.length})`,
          severity: "medium",
          description: "The general pasteboard is readable by other apps. Lines handling passwords/tokens/keys next to UIPasteboard.general were found.",
          evidence: pasteboard.slice(0, 15),
          remediation: "Avoid copying secrets; if you must, use a local-only pasteboard item with an expiration date.",
        }),
      );
    }
    if (findings.length === 0) {
      findings.push(
        kit.make({
          suffix: "ok",
          title: "No weak keychain/storage patterns found",
          severity: "info",
          description:
            "No kSecAttrAccessibleAlways, secret-named UserDefaults writes or pasteboard use was found by line pattern. This can't see values assembled indirectly.",
          evidence: [`scanned ${files.length} source file(s)`],
        }),
      );
    }
    return findings;
  },

  protect: emitProtect(ID, {
    subdir: ["ios", "keychain-exposure"],
    files: { "SECURE-STORAGE.md": GUIDE },
    summary: "Emitted an iOS secure-storage guide (keychain accessibility, access control, pasteboard).",
    manualSteps: ["Migrate secrets from UserDefaults to the Keychain and tighten accessibility classes."],
  }),
};
