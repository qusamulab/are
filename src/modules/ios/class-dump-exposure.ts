import { findingKit } from "../../core/finding.js";
import { requireSourceDir, scanSource } from "../../engine/scan.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";

/**
 * iOS — class-dump / Objective-C metadata exposure.
 *
 * Objective-C emits rich runtime metadata (class names, method selectors,
 * property names, protocols) that tools like class-dump — and REA's Apple ObjC
 * metadata readers — recover even from a stripped binary, giving an attacker a
 * near-complete API map. Swift (with library-evolution off and `final` types)
 * exposes far less. This module estimates the Objective-C surface in the source.
 */

const ID = "ios.class-dump-exposure";
const THREATS = ["class-dump", "ObjC runtime metadata", "otool -ov", "REA ObjC reader"];
const kit = findingKit(ID, "ios", THREATS);

const OBJC_INDICATORS = [
  "@interface",
  "@implementation",
  "@protocol",
  "@objc",
  "@objcMembers",
  "NSObject",
  "objc_msgSend",
];

export const iosClassDumpExposure: DefenseModule = {
  id: ID,
  name: "iOS class-dump exposure",
  platform: "ios",
  description:
    "Estimates how much Objective-C runtime metadata (class/method names) an attacker can recover with class-dump.",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    return target.platform === "ios";
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const guard = await requireSourceDir(target, kit, "Point ARE at the app's source directory. Inspecting a packaged .ipa directly is planned.");
    if (guard) return [guard];

    const scan = await scanSource(target.path, OBJC_INDICATORS);

    if (scan.matched.length === 0) {
      return [
        kit.make({
          suffix: "minimal",
          title: "Minimal Objective-C surface",
          severity: "info",
          description:
            "No significant Objective-C metadata indicators were found. A predominantly Swift codebase exposes much less to class-dump. Keep @objc annotations to the minimum the framework requires and mark types `final` where possible.",
          evidence: [`scanned ${scan.filesScanned} source file(s)`],
        }),
      ];
    }

    // The broader the ObjC surface, the more a class-dump reveals.
    const severity = scan.matched.length > 15 ? "medium" : "low";
    return [
      kit.make({
        suffix: "exposed",
        title: "Objective-C metadata exposed to class-dump",
        severity,
        description:
          "Objective-C constructs were found across the source. ObjC emits class names, method selectors and property names into runtime metadata that class-dump recovers even after symbol stripping, handing an attacker a readable API map. This is inherent to ObjC — reduce the exposed surface and avoid descriptive names for sensitive logic.",
        evidence: scan.matched.slice(0, 20),
        remediation:
          "Prefer Swift for sensitive logic; keep @objc exposure minimal and types `final`; strip symbols (STRIP_STYLE = all, DEPLOYMENT_POSTPROCESSING = YES) in release; avoid leaking intent through class/method names.",
      }),
    ];
  },
};
